"""Custom detection rule engine for Vervet."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Literal
from uuid import uuid4

import regex
from pydantic import BaseModel, Field

from api.services.log_store import log_store

logger = logging.getLogger(__name__)

MAX_REGEX_LENGTH = 200
MAX_REGEX_REPEAT = 1000
MAX_REGEX_CONDITIONS = 20
RULE_MATCH_TIMEOUT_SECONDS = 0.25
RULE_EVALUATION_BUDGET_SECONDS = 5.0
EVALUATE_ALL_BUDGET_SECONDS = 30.0

# VERSION0 classes can start with a literal ] and contain POSIX classes.
_REGEX_CLASS = re.compile(r"\[\^?\]?(?:\\[\s\S]|\[:\^?[\w=: &./-]+:\]|[^\\\]])*\]")
_REGEX_COMMENT = re.compile(r"\(\?#(?:\\[\s\S]|[^\\)])*\)")
_VERBOSE_GAP = re.compile(r"(?:\s|#[^\n]*+)")
_FLAG = r"[aiLmsuxfwprbe]|V[01]"
_REGEX_FLAGS = re.compile(rf"\(\?((?:{_FLAG})*)(?:-((?:{_FLAG})+))?([:)])")
_VERBOSE_REGEX_FLAGS = re.compile(
    rf"\(\?((?:{_VERBOSE_GAP.pattern}|{_FLAG})*)"
    rf"(?:-((?:{_VERBOSE_GAP.pattern}|{_FLAG})*))?([:)])"
)
_REGEX_REPEAT = re.compile(r"\{([0-9]*)(?:,([0-9]*))?\}")

SEVERITIES = {"low", "medium", "high", "critical"}
OPERATORS = {"eq", "neq", "contains", "regex", "gt", "lt", "in", "not_in", "cidr_match"}
RULE_FIELDS = {
    "src_ip", "dst_ip", "src_port", "dst_port", "proto", "conn_state", "service",
    "dns_query", "http_method", "http_uri", "http_status", "user_agent", "tls_server_name",
    "bytes_orig", "bytes_resp", "duration",
}

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RULES_FILE = os.path.join(ROOT_DIR, "data", "rules.json")


def _check_regex_repeats(pattern: str) -> None:
    pos = 0
    verbose = False
    # Each frame stores the prior verbose flag and the largest expansion in the group.
    groups = [(False, 1)]
    atom_expansion = 1
    while pos < len(pattern):
        char = pattern[pos]
        if verbose and (gap := _VERBOSE_GAP.match(pattern, pos)):
            pos = gap.end()
            continue
        if char == "\\":
            atom_expansion = 1
            pos += 2
            continue
        if char == "[" and (match := _REGEX_CLASS.match(pattern, pos)):
            atom_expansion = 1
            pos = match.end()
            continue
        if char == "(":
            if match := _REGEX_COMMENT.match(pattern, pos):
                pos = match.end()
                continue
            flag_pattern = _VERBOSE_REGEX_FLAGS if verbose else _REGEX_FLAGS
            if flags := flag_pattern.match(pattern, pos):
                enabled, disabled, end = flags.groups()
                enabled = _VERBOSE_GAP.sub("", enabled)
                disabled = _VERBOSE_GAP.sub("", disabled or "")
                if end == ":":
                    groups.append((verbose, 1))
                    atom_expansion = 1
                verbose = (verbose or "x" in enabled) and "x" not in disabled
                pos = flags.end()
                continue
            groups.append((verbose, 1))

        if char == ")" and len(groups) > 1:
            verbose, atom_expansion = groups.pop()
        elif char == "{":
            # In verbose mode the engine ignores spaces and line comments within bounds.
            candidate = _VERBOSE_GAP.sub("", pattern[pos:]) if verbose else pattern[pos:]
            if repeat := _REGEX_REPEAT.match(candidate):
                lower, upper = repeat.groups()
                atom_expansion *= max(int(lower or 0), int(upper or 0))
            else:
                atom_expansion = 1
        else:
            atom_expansion = 1

        if atom_expansion > MAX_REGEX_REPEAT:
            raise ValueError(f"Regex repeat expansion exceeds {MAX_REGEX_REPEAT}")
        prior_verbose, group_expansion = groups[-1]
        groups[-1] = (prior_verbose, max(group_expansion, atom_expansion))
        pos += 1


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


@dataclass
class _RuleEvaluation:
    matches: list[dict[str, Any]] = field(default_factory=list)
    undecided_events: int = 0
    regex_timed_out: bool = False
    budget_exhausted: bool = False

    def status(self) -> dict[str, int | bool]:
        return {
            "undecided_events": self.undecided_events,
            "regex_timed_out": self.regex_timed_out,
            "budget_exhausted": self.budget_exhausted,
        }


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
        updates = payload.model_dump(exclude_unset=True)
        conditions_changed = "conditions" in updates
        if conditions_changed:
            existing = self.get_rule(rule_id)
            if existing is None:
                return None
            self._validate_payload(updates.get("logic", existing.logic), payload.conditions)

        with self._lock:
            rules = self._load()
            for idx, rule in enumerate(rules):
                if rule.id != rule_id:
                    continue

                if not conditions_changed:
                    # Stored patterns that predate validation must not block metadata edits.
                    self._validate_payload(updates.get("logic", rule.logic), rule.conditions, check_regex=False)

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
        deadline = time.monotonic() + RULE_EVALUATION_BUDGET_SECONDS
        result = self._evaluate_rule(rule, deadline)
        return {
            "rule_id": rule.id,
            "rule_name": rule.name,
            "match_count": len(result.matches),
            "sample_matches": result.matches[:25],
            **result.status(),
        }

    def evaluate_enabled(self) -> dict[str, Any]:
        deadline = time.monotonic() + EVALUATE_ALL_BUDGET_SECONDS
        summary: list[dict[str, Any]] = []
        match_counts: dict[str, int] = {}
        budget_exhausted = False

        for rule in self.list_rules():
            if not rule.enabled:
                continue

            now = time.monotonic()
            skipped = budget_exhausted or now >= deadline
            if skipped:
                budget_exhausted = True
                result = _RuleEvaluation()
            else:
                rule_deadline = min(deadline, now + RULE_EVALUATION_BUDGET_SECONDS)
                result = self._evaluate_rule(rule, rule_deadline)
                match_counts[rule.id] = len(result.matches)
                budget_exhausted = result.budget_exhausted and rule_deadline == deadline
            summary.append({
                "rule_id": rule.id,
                "rule_name": rule.name,
                "severity": rule.severity,
                "matches": len(result.matches),
                "sample_matches": result.matches[:10],
                "skipped": skipped,
                **result.status(),
            })

        # Apply counters to the latest rules so evaluation cannot overwrite edits.
        if match_counts:
            with self._lock:
                rules = self._load()
                now = self._now()
                for rule in rules:
                    if rule.id in match_counts:
                        rule.hit_count += match_counts[rule.id]
                        rule.updated_at = now
                self._save(rules)
        return {
            "evaluated_rules": len(match_counts),
            "total_matches": sum(match_counts.values()),
            "results": summary,
            "budget_exhausted": budget_exhausted,
        }

    def _validate_payload(
        self, logic: str | None, conditions: list[RuleCondition] | None, *, check_regex: bool = True,
    ):
        if logic not in {"AND", "OR"}:
            raise ValueError("logic must be AND or OR")
        if conditions is None:
            raise ValueError("conditions must be a list")
        if check_regex and sum(cond.operator == "regex" for cond in conditions) > MAX_REGEX_CONDITIONS:
            raise ValueError(f"Rule cannot have more than {MAX_REGEX_CONDITIONS} regex conditions")
        for cond in conditions:
            if cond.operator not in OPERATORS:
                raise ValueError(f"unsupported operator: {cond.operator}")
            if cond.field not in RULE_FIELDS:
                raise ValueError(f"unsupported field: {cond.field}")
            if check_regex and cond.operator == "regex":
                self._compile_regex(str(cond.value))

    def _iter_events(self) -> Iterator[dict[str, Any]]:

        for conn in list(log_store.get_connections()):
            row = conn.model_dump()
            yield {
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
            }

        for dns in list(log_store.get_dns_queries()):
            row = dns.model_dump()
            yield {
                "kind": "dns",
                "src_ip": row.get("src_ip"),
                "dst_ip": row.get("dst_ip"),
                "src_port": row.get("src_port"),
                "dst_port": row.get("dst_port"),
                "dns_query": row.get("query"),
                "proto": "udp",
                "service": "dns",
                "timestamp": row.get("timestamp"),
            }

        for alert in list(log_store.get_alerts()):
            row = alert.model_dump()
            yield {
                "kind": "alert",
                "src_ip": row.get("src_ip"),
                "dst_ip": row.get("dst_ip"),
                "src_port": row.get("src_port"),
                "dst_port": row.get("dst_port"),
                "proto": row.get("proto"),
                "service": "ids",
                "user_agent": row.get("signature"),
                "timestamp": row.get("timestamp"),
            }

    def _evaluate_rule(self, rule: RuleDefinition, deadline: float) -> _RuleEvaluation:
        result = self._evaluate_rule_events(rule, deadline)
        if result.regex_timed_out or result.budget_exhausted:
            logger.warning(
                "Rule %s evaluation incomplete (regex_timed_out=%s, budget_exhausted=%s)",
                rule.id, result.regex_timed_out, result.budget_exhausted,
            )
        return result

    def _evaluate_rule_events(self, rule: RuleDefinition, deadline: float) -> _RuleEvaluation:
        result = _RuleEvaluation()
        timed_out_patterns: set[regex.Pattern[str]] = set()
        compiled_patterns: dict[str, regex.Pattern[str] | None] = {}
        conditions: list[tuple[RuleCondition, regex.Pattern[str] | None]] = []
        for condition in rule.conditions:
            if time.monotonic() >= deadline:
                result.budget_exhausted = True
                return result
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

        conditions.sort(key=lambda item: item[0].operator == "regex")
        decisive_match = rule.logic == "OR"

        for event in self._iter_events():
            now = time.monotonic()
            if now >= deadline:
                result.budget_exhausted = True
                break

            undecided = False
            for condition, pattern in conditions:
                matched = None
                if pattern is None:
                    matched = condition.operator != "regex" and self._match_condition(event, condition)
                elif pattern not in timed_out_patterns:
                    try:
                        matched = self._match_condition(
                            event, condition, pattern, timeout=min(RULE_MATCH_TIMEOUT_SECONDS, deadline - now),
                        )
                    except TimeoutError:
                        timed_out_patterns.add(pattern)
                        result.regex_timed_out = True

                now = time.monotonic()
                if now >= deadline:
                    result.undecided_events += 1
                    result.budget_exhausted = True
                    return result
                if matched == decisive_match:
                    if matched:
                        result.matches.append(event)
                    break
                if matched is None:
                    undecided = True
            else:
                if undecided:
                    result.undecided_events += 1
                elif not decisive_match:
                    result.matches.append(event)

        return result

    @staticmethod
    def _compile_regex(pattern: str) -> regex.Pattern[str]:
        if len(pattern) > MAX_REGEX_LENGTH:
            raise ValueError(f"Regex pattern exceeds {MAX_REGEX_LENGTH} character limit")
        _check_regex_repeats(pattern)
        try:
            return regex.compile(pattern, flags=regex.IGNORECASE | regex.VERSION0)
        except (regex.error, ValueError, OverflowError, RecursionError, MemoryError) as exc:
            raise ValueError(f"Invalid regex pattern: {exc}") from exc

    def _match_condition(
        self, event: dict[str, Any], cond: RuleCondition, pattern: regex.Pattern[str] | None = None,
        *, timeout: float | None = None,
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
            if timeout is None:
                timeout = RULE_MATCH_TIMEOUT_SECONDS
            return pattern.search(str(left or ""), timeout=timeout) is not None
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
