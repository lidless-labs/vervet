"""Custom detection rule engine for Vervet."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Literal
from uuid import uuid4

import regex
from pydantic import BaseModel, Field

from api.services.log_store import log_store

logger = logging.getLogger(__name__)

MAX_REGEX_LENGTH = 200
RULE_MATCH_TIMEOUT_SECONDS = 0.25

SEVERITIES = {"low", "medium", "high", "critical"}
OPERATORS = {"eq", "neq", "contains", "regex", "gt", "lt", "in", "not_in", "cidr_match"}
RULE_FIELDS = {
    "src_ip", "dst_ip", "src_port", "dst_port", "proto", "conn_state", "service",
    "dns_query", "http_method", "http_uri", "http_status", "user_agent", "tls_server_name",
    "bytes_orig", "bytes_resp", "duration",
}

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RULES_FILE = os.path.join(ROOT_DIR, "data", "rules.json")


class RuleCondition(BaseModel):
    field: str
    operator: str
    value: Any


class RuleDefinition(BaseModel):
    id: str
    name: str
    description: str = ""
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    enabled: bool = True
    logic: Literal["AND", "OR"] = "AND"
    conditions: list[RuleCondition] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=list)
    created_at: str
    updated_at: str
    hit_count: int = 0
    source: str | None = None


class RuleCreate(BaseModel):
    name: str
    description: str = ""
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    enabled: bool = True
    logic: Literal["AND", "OR"] = "AND"
    conditions: list[RuleCondition] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=list)
    source: str | None = None


class RuleUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    enabled: bool | None = None
    logic: Literal["AND", "OR"] | None = None
    conditions: list[RuleCondition] | None = None
    actions: list[str] | None = None
    hit_count: int | None = None
    source: str | None = None


class RuleEngine:
    def __init__(self, rules_file: str = RULES_FILE):
        self.rules_file = rules_file
        self._lock = Lock()
        self._ensure_file()

    def _ensure_file(self):
        os.makedirs(os.path.dirname(self.rules_file), exist_ok=True)
        if not os.path.exists(self.rules_file):
            with open(self.rules_file, "w", encoding="utf-8") as f:
                json.dump([], f, indent=2)

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def _load(self) -> list[RuleDefinition]:
        self._ensure_file()
        with open(self.rules_file, "r", encoding="utf-8") as f:
            data = json.load(f) or []
        return [RuleDefinition(**r) for r in data]

    def _save(self, rules: list[RuleDefinition]):
        with open(self.rules_file, "w", encoding="utf-8") as f:
            json.dump([r.model_dump() for r in rules], f, indent=2)

    def list_rules(self) -> list[RuleDefinition]:
        with self._lock:
            return self._load()

    def get_rule(self, rule_id: str) -> RuleDefinition | None:
        for rule in self.list_rules():
            if rule.id == rule_id:
                return rule
        return None

    def create_rule(self, payload: RuleCreate) -> RuleDefinition:
        self._validate_payload(payload.logic, payload.conditions)
        now = self._now()
        rule = RuleDefinition(
            id=str(uuid4()),
            name=payload.name.strip(),
            description=payload.description,
            severity=payload.severity,
            enabled=payload.enabled,
            logic=payload.logic,
            conditions=payload.conditions,
            actions=payload.actions,
            created_at=now,
            updated_at=now,
            hit_count=0,
            source=payload.source,
        )
        with self._lock:
            rules = self._load()
            rules.append(rule)
            self._save(rules)
        return rule

    def update_rule(self, rule_id: str, payload: RuleUpdate) -> RuleDefinition | None:
        with self._lock:
            rules = self._load()
            for idx, rule in enumerate(rules):
                if rule.id != rule_id:
                    continue

                updates = payload.model_dump(exclude_unset=True)
                next_logic = updates.get("logic", rule.logic)
                conditions_changed = "conditions" in updates
                next_conditions = payload.conditions if conditions_changed else rule.conditions
                # Stored patterns that predate validation must not block metadata edits.
                self._validate_payload(next_logic, next_conditions, check_regex=conditions_changed)

                merged = rule.model_dump()
                merged.update(updates)
                merged["updated_at"] = self._now()
                updated = RuleDefinition(**merged)
                rules[idx] = updated
                self._save(rules)
                return updated
            return None

    def delete_rule(self, rule_id: str) -> bool:
        with self._lock:
            rules = self._load()
            next_rules = [r for r in rules if r.id != rule_id]
            if len(next_rules) == len(rules):
                return False
            self._save(next_rules)
            return True

    def test_rule(self, rule: RuleDefinition) -> dict[str, Any]:
        matches, timed_out_events = self._evaluate_rule(rule)
        return {
            "rule_id": rule.id,
            "rule_name": rule.name,
            "match_count": len(matches),
            "sample_matches": matches[:25],
            "timed_out_events": timed_out_events,
        }

    def evaluate_enabled(self) -> dict[str, Any]:
        summary: list[dict[str, Any]] = []

        for rule in self.list_rules():
            if not rule.enabled:
                continue

            matches, timed_out_events = self._evaluate_rule(rule)
            summary.append({
                "rule_id": rule.id,
                "rule_name": rule.name,
                "severity": rule.severity,
                "matches": len(matches),
                "sample_matches": matches[:10],
                "timed_out_events": timed_out_events,
            })

        # Apply counters to the latest rules so evaluation cannot overwrite edits.
        if summary:
            match_counts = {result["rule_id"]: result["matches"] for result in summary}
            with self._lock:
                rules = self._load()
                now = self._now()
                for rule in rules:
                    if rule.id in match_counts:
                        rule.hit_count += match_counts[rule.id]
                        rule.updated_at = now
                self._save(rules)
        return {
            "evaluated_rules": len(summary),
            "total_matches": sum(r["matches"] for r in summary),
            "results": summary,
        }

    def _validate_payload(
        self, logic: str | None, conditions: list[RuleCondition] | None, *, check_regex: bool = True,
    ):
        if logic not in {"AND", "OR"}:
            raise ValueError("logic must be AND or OR")
        if conditions is None:
            raise ValueError("conditions must be a list")
        for cond in conditions:
            if cond.operator not in OPERATORS:
                raise ValueError(f"unsupported operator: {cond.operator}")
            if cond.field not in RULE_FIELDS:
                raise ValueError(f"unsupported field: {cond.field}")
            if check_regex and cond.operator == "regex":
                self._compile_regex(str(cond.value))

    def _iter_events(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []

        for conn in list(log_store.get_connections()):
            row = conn.model_dump()
            events.append({
                "kind": "connection",
                "uid": row.get("uid"),
                "src_ip": row.get("src_ip"),
                "dst_ip": row.get("dst_ip"),
                "src_port": row.get("src_port"),
                "dst_port": row.get("dst_port"),
                "proto": row.get("proto"),
                "conn_state": row.get("conn_state"),
                "service": row.get("service"),
                "bytes_orig": row.get("bytes_sent"),
                "bytes_resp": row.get("bytes_recv"),
                "duration": row.get("duration"),
                "timestamp": row.get("timestamp"),
            })

        for dns in list(log_store.get_dns_queries()):
            row = dns.model_dump()
            events.append({
                "kind": "dns",
                "src_ip": row.get("src_ip"),
                "dst_ip": row.get("dst_ip"),
                "src_port": row.get("src_port"),
                "dst_port": row.get("dst_port"),
                "dns_query": row.get("query"),
                "proto": "udp",
                "service": "dns",
                "timestamp": row.get("timestamp"),
            })

        for alert in list(log_store.get_alerts()):
            row = alert.model_dump()
            events.append({
                "kind": "alert",
                "src_ip": row.get("src_ip"),
                "dst_ip": row.get("dst_ip"),
                "src_port": row.get("src_port"),
                "dst_port": row.get("dst_port"),
                "proto": row.get("proto"),
                "service": "ids",
                "user_agent": row.get("signature"),
                "timestamp": row.get("timestamp"),
            })

        return events

    def _evaluate_rule(self, rule: RuleDefinition) -> tuple[list[dict[str, Any]], int]:
        matches: list[dict[str, Any]] = []
        timed_out_events = 0
        compiled_patterns: dict[str, regex.Pattern[str] | None] = {}
        conditions: list[tuple[RuleCondition, regex.Pattern[str] | None]] = []
        for condition in rule.conditions:
            compiled = None
            if condition.operator == "regex":
                pattern = str(condition.value)
                if pattern not in compiled_patterns:
                    try:
                        compiled_patterns[pattern] = self._compile_regex(pattern)
                    except ValueError:
                        # Older rules may have been saved without validation.
                        compiled_patterns[pattern] = None
                compiled = compiled_patterns[pattern]
            conditions.append((condition, compiled))

        for event in self._iter_events():
            try:
                outcomes = [
                    (condition.operator != "regex" or pattern is not None)
                    and self._match_condition(event, condition, pattern)
                    for condition, pattern in conditions
                ]
            except TimeoutError:
                timed_out_events += 1
                continue
            passed = all(outcomes) if rule.logic == "AND" else any(outcomes)
            if passed:
                matches.append(event)
        if timed_out_events:
            logger.warning("Regex match timed out for rule %s on %d events", rule.id, timed_out_events)
        return matches, timed_out_events

    @staticmethod
    def _compile_regex(pattern: str) -> regex.Pattern[str]:
        if len(pattern) > MAX_REGEX_LENGTH:
            raise ValueError(f"Regex pattern exceeds {MAX_REGEX_LENGTH} character limit")
        try:
            return regex.compile(pattern, flags=regex.IGNORECASE | regex.VERSION0)
        except (regex.error, ValueError, OverflowError, RecursionError) as exc:
            raise ValueError(f"Invalid regex pattern: {exc}") from exc

    def _match_condition(
        self, event: dict[str, Any], cond: RuleCondition, pattern: regex.Pattern[str] | None = None,
    ) -> bool:
        left = event.get(cond.field)
        op = cond.operator
        right = cond.value

        if op == "eq":
            return str(left) == str(right)
        if op == "neq":
            return str(left) != str(right)
        if op == "contains":
            return str(right).lower() in str(left or "").lower()
        if op == "regex":
            if pattern is None:
                try:
                    pattern = self._compile_regex(str(right))
                except ValueError:
                    return False
            # The evaluation skips and counts events when a search exceeds this limit.
            return pattern.search(str(left or ""), timeout=RULE_MATCH_TIMEOUT_SECONDS) is not None
        if op == "gt":
            try:
                return float(left) > float(right)
            except (TypeError, ValueError):
                return False
        if op == "lt":
            try:
                return float(left) < float(right)
            except (TypeError, ValueError):
                return False
        if op == "in":
            if isinstance(right, list):
                return str(left) in [str(v) for v in right]
            return str(left) in [v.strip() for v in str(right).split(",")]
        if op == "not_in":
            if isinstance(right, list):
                return str(left) not in [str(v) for v in right]
            return str(left) not in [v.strip() for v in str(right).split(",")]
        if op == "cidr_match":
            try:
                return ipaddress.ip_address(str(left)) in ipaddress.ip_network(str(right), strict=False)
            except ValueError:
                return False

        return False


rule_engine = RuleEngine()
