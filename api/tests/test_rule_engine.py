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
    pytest.param("needle", "x" * 4090 + "NEEDLE", 1, id="match-at-former-value-limit"),
    pytest.param("needle", "x" * 4091 + "NEEDLE", 1, id="match-past-former-value-limit"),
])
def test_saved_rule_regex_matches_full_field(monkeypatch, tmp_path, pattern, value, count):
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


@pytest.mark.parametrize("pattern, message", [
    ("a" * 201, "character limit"),
    ("[", "Invalid regex pattern"),
])
def test_regex_validation_on_create_and_update(tmp_path, pattern, message):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    conditions = [RuleCondition(field="user_agent", operator="regex", value=pattern)]
    rule = engine.create_rule(RuleCreate(name="Valid rule"))
    with pytest.raises(ValueError, match=message):
        engine.create_rule(RuleCreate(name="Invalid rule", conditions=conditions))
    with pytest.raises(ValueError, match=message):
        engine.update_rule(rule.id, RuleUpdate(conditions=conditions))
    assert engine.list_rules() == [rule]


def test_regex_condition_without_precompiled_pattern(tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    cond = RuleCondition(field="user_agent", operator="regex", value="needle")
    assert engine._match_condition({"user_agent": "NEEDLE"}, cond)


def test_evaluation_preserves_rules_added_after_snapshot(monkeypatch, tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    rule = engine.create_rule(RuleCreate(name="Existing rule"))

    def evaluate(_rule):
        engine.create_rule(RuleCreate(name="Concurrent rule"))
        return [{"user_agent": "example"}]

    monkeypatch.setattr(engine, "_evaluate_rule", evaluate)
    assert engine.evaluate_enabled()["total_matches"] == 1
    original, added = engine.list_rules()
    assert original.id == rule.id
    assert original.hit_count == 1
    assert added.name == "Concurrent rule"


def test_legacy_invalid_regex_stays_loadable(monkeypatch, tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    rule = engine.create_rule(RuleCreate(name="Legacy rule"))
    rule.conditions = [RuleCondition(field="user_agent", operator="regex", value="[")]
    engine._save([rule])

    monkeypatch.setattr(engine, "_iter_events", lambda: [{"user_agent": "example"}])
    assert engine.test_rule(engine.list_rules()[0])["match_count"] == 0


def test_metadata_update_ignores_stored_invalid_regex(tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    rule = engine.create_rule(RuleCreate(name="Legacy rule"))
    stored = engine.list_rules()
    stored[0].conditions = [RuleCondition(field="user_agent", operator="regex", value="a" * 300)]
    engine._save(stored)
    updated = engine.update_rule(rule.id, RuleUpdate(enabled=False))
    assert updated is not None and updated.enabled is False
    with pytest.raises(ValueError, match="character limit"):
        engine.update_rule(rule.id, RuleUpdate(conditions=updated.conditions))
