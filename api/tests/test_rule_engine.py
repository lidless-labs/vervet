"""Tests for custom detection rule engine."""
from unittest.mock import patch

import pytest

from api.services import rule_engine as rule_module
from api.services.rule_engine import RuleCondition, RuleCreate, RuleEngine, RuleUpdate


def test_rule_crud(tmp_path):
    rules_file = tmp_path / "rules.json"
    engine = RuleEngine(str(rules_file))

    created = engine.create_rule(RuleCreate(
        name="Test Rule",
        description="demo",
        severity="medium",
        enabled=True,
        logic="AND",
        conditions=[RuleCondition(field="src_ip", operator="eq", value="203.0.113.1")],
        actions=["alert"],
    ))

    assert created.id
    rules = engine.list_rules()
    assert len(rules) == 1

    updated = engine.update_rule(created.id, RuleUpdate(enabled=False))
    assert updated is not None
    assert updated.enabled is False

    deleted = engine.delete_rule(created.id)
    assert deleted is True
    assert engine.list_rules() == []


def test_condition_matching(tmp_path):
    rules_file = tmp_path / "rules.json"
    engine = RuleEngine(str(rules_file))

    cond = RuleCondition(field="dst_port", operator="in", value=[80, 443])
    assert engine._match_condition({"dst_port": 443}, cond)

    cond2 = RuleCondition(field="src_ip", operator="cidr_match", value="198.18.0.0/15")
    assert engine._match_condition({"src_ip": "198.19.81.2"}, cond2)


@pytest.mark.parametrize("pattern, value, count", [
    pytest.param("a" * 200, "A" * 200, 1, id="pattern-at-limit"),
    pytest.param("a" * 201, "A" * 201, 0, id="pattern-over-limit"),
    pytest.param("[", "example", 0, id="invalid-pattern"),
    pytest.param("needle", "x" * 4090 + "NEEDLE", 1, id="match-at-value-limit"),
    pytest.param("needle", "x" * 4091 + "NEEDLE", 0, id="match-past-value-limit"),
])
def test_saved_rule_regex_bounds(monkeypatch, tmp_path, pattern, value, count):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    engine.create_rule(RuleCreate(
        name="Regex rule",
        conditions=[RuleCondition(field="user_agent", operator="regex", value=pattern)],
    ))
    monkeypatch.setattr(engine, "_iter_events", lambda: [{"user_agent": value}])
    assert engine.evaluate_enabled()["total_matches"] == count


def test_regex_compiled_once_per_evaluation(monkeypatch, tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    rule = engine.create_rule(RuleCreate(
        name="Regex rule",
        conditions=[
            RuleCondition(field="user_agent", operator="regex", value="needle"),
            RuleCondition(field="http_uri", operator="regex", value="needle"),
        ],
    ))
    events = [{"user_agent": "NEEDLE", "http_uri": "/needle"}] * 3
    monkeypatch.setattr(engine, "_iter_events", lambda: events)
    with patch.object(rule_module.re, "compile", wraps=rule_module.re.compile) as compile_pattern:
        assert engine.test_rule(rule)["match_count"] == len(events)
    compile_pattern.assert_called_once_with("needle", flags=rule_module.re.IGNORECASE)
