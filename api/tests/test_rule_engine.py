"""Tests for custom detection rule engine."""
from time import perf_counter
from unittest.mock import Mock, patch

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
    with patch.object(rule_module.regex, "compile", wraps=rule_module.regex.compile) as compile_pattern:
        assert engine.test_rule(rule)["match_count"] == len(events)
    compile_pattern.assert_called_once_with(
        "needle", flags=rule_module.regex.IGNORECASE | rule_module.regex.VERSION0,
    )


@pytest.mark.parametrize("evaluate_enabled", [False, True], ids=["test-rule", "evaluate-enabled"])
def test_regex_timeout_preserves_decidable_or_matches(
    monkeypatch, tmp_path, caplog, evaluate_enabled,
):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    rule = engine.create_rule(RuleCreate(
        name="Regex rule",
        logic="OR",
        conditions=[
            RuleCondition(field="user_agent", operator="regex", value="needle"),
            RuleCondition(field="service", operator="eq", value="http"),
        ],
    ))
    first = {"user_agent": "first", "service": "http"}
    second = {"user_agent": "second"}
    third = {"user_agent": "third", "service": "http"}
    monkeypatch.setattr(engine, "_iter_events", lambda: [first, second, third])
    pattern = Mock()
    pattern.search.side_effect = TimeoutError
    monkeypatch.setattr(engine, "_compile_regex", lambda _: pattern)

    if evaluate_enabled:
        summary = engine.evaluate_enabled()
        assert summary["total_matches"] == 2
        result = summary["results"][0]
        assert result["matches"] == 2
    else:
        result = engine.test_rule(rule)
        assert result["match_count"] == 2

    assert result["timed_out_events"] == 1
    assert result["aborted"] is True
    assert result["abort_reason"] == "regex_timeout"
    assert result["sample_matches"] == [first, third]
    pattern.search.assert_called_once_with("second", timeout=0.25)
    assert len(caplog.records) == 1
    assert caplog.records[0].levelname == "WARNING"
    assert rule.id in caplog.records[0].getMessage()
    assert "regex_timeout" in caplog.records[0].getMessage()


def test_regex_timeout_can_be_resolved_by_another_regex(monkeypatch, tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    rule = engine.create_rule(RuleCreate(
        name="Regex rule",
        logic="OR",
        conditions=[
            RuleCondition(field="user_agent", operator="regex", value="slow"),
            RuleCondition(field="user_agent", operator="regex", value="needle"),
        ],
    ))
    slow = Mock()
    slow.search.side_effect = TimeoutError
    patterns = {"slow": slow, "needle": engine._compile_regex("needle")}
    monkeypatch.setattr(engine, "_compile_regex", patterns.__getitem__)
    event = {"user_agent": "needle"}
    monkeypatch.setattr(engine, "_iter_events", lambda: [event, event])

    result = engine.test_rule(rule)

    assert result["match_count"] == 2
    assert result["timed_out_events"] == 0
    slow.search.assert_called_once()


def test_false_and_condition_skips_regex(monkeypatch, tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    rule = engine.create_rule(RuleCreate(
        name="Regex rule",
        conditions=[
            RuleCondition(field="user_agent", operator="regex", value="needle"),
            RuleCondition(field="service", operator="eq", value="http"),
        ],
    ))
    monkeypatch.setattr(engine, "_iter_events", lambda: [{"service": "dns"}])
    pattern = Mock()
    pattern.search.side_effect = TimeoutError
    monkeypatch.setattr(engine, "_compile_regex", lambda _: pattern)

    result = engine.test_rule(rule)

    assert result["match_count"] == result["timed_out_events"] == 0
    assert result["aborted"] is False
    assert result["abort_reason"] is None
    pattern.search.assert_not_called()


def test_real_regex_timeout_opens_circuit(monkeypatch, tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    rule = engine.create_rule(RuleCreate(
        name="Regex rule",
        conditions=[RuleCondition(field="user_agent", operator="regex", value="(a|aa)+b")],
    ))
    monkeypatch.setattr(engine, "_iter_events", lambda: [{"user_agent": "a" * 30 + "!"}] * 3)

    start = perf_counter()
    result = engine.test_rule(rule)
    assert perf_counter() - start < 1
    assert result["match_count"] == 0
    assert result["timed_out_events"] == 1
    assert result["aborted"] is True
    assert result["abort_reason"] == "regex_timeout"


def test_rule_evaluation_stops_at_time_budget(monkeypatch, tmp_path, caplog):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    rule = engine.create_rule(RuleCreate(name="Match every event"))
    events = [{"service": "http"}, {"service": "dns"}]
    monkeypatch.setattr(engine, "_iter_events", lambda: events)
    times = iter([0.0, 0.0, 0.002])
    monkeypatch.setattr(rule_module, "RULE_EVALUATION_BUDGET_SECONDS", 0.001)
    with patch.object(rule_module, "time", monotonic=lambda: next(times)):
        result = engine.test_rule(rule)

    assert result["sample_matches"] == events[:1]
    assert result["timed_out_events"] == 0
    assert result["aborted"] is True
    assert result["abort_reason"] == "time_budget"
    assert len(caplog.records) == 1
    assert rule.id in caplog.text
    assert "time_budget" in caplog.text


def test_nested_repeat_non_match_finishes_quickly(monkeypatch, tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    pattern = "(a+)+$"
    rule = engine.create_rule(RuleCreate(
        name="Regex rule",
        conditions=[RuleCondition(field="user_agent", operator="regex", value=pattern)],
    ))
    # Fail before searching if rule evaluation is switched back to an unbounded engine.
    assert isinstance(engine._compile_regex(pattern), rule_module.regex.Pattern)
    monkeypatch.setattr(engine, "_iter_events", lambda: [{"user_agent": "a" * 30 + "!"}])

    start = perf_counter()
    result = engine.test_rule(rule)
    assert perf_counter() - start < 0.5
    assert result["match_count"] == 0


@pytest.mark.parametrize("pattern, message", [
    ("a" * 201, "character limit"),
    ("[", "Invalid regex pattern"),
    ("a{1001}", "Regex repeat count exceeds 1000"),
    ("a{1001,}", "Regex repeat count exceeds 1000"),
    ("a{,1001}", "Regex repeat count exceeds 1000"),
    ("(?x)a{ 2, 1001 }", "Regex repeat count exceeds 1000"),
    ("(?x)a{1 # comment\n 001}", "Regex repeat count exceeds 1000"),
    ("(?x)(? - x :#a{1001})", "Regex repeat count exceeds 1000"),
    ("(?V1)needle", "Invalid regex pattern"),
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


@pytest.mark.parametrize("pattern", [
    "a{1000}", "a{2,1000}", "a{1000,}", "a{,1000}",
    r"\{5000\}", "[{5000}]", "[]a{5000}]", "[[:alpha:]{5000}]",
    "(?R)", "(?x)a{ 2, 1000 }", "(?# literal {5000})a",
    "(?x)# literal [{5000}]\na{2}",
])
def test_regex_repeat_limit_allows_supported_patterns(pattern):
    assert isinstance(RuleEngine._compile_regex(pattern), rule_module.regex.Pattern)


def test_large_regex_repeat_rejected_before_compile(monkeypatch):
    compile_pattern = Mock(side_effect=AssertionError("large repeat reached the engine"))
    monkeypatch.setattr(rule_module.regex, "compile", compile_pattern)
    start = perf_counter()
    with pytest.raises(ValueError, match="Regex repeat count exceeds 1000"):
        RuleEngine._compile_regex("(a{100000000})")
    assert perf_counter() - start < 1


def test_regex_compile_handles_memory_error(monkeypatch):
    monkeypatch.setattr(rule_module.regex, "compile", Mock(side_effect=MemoryError))
    with pytest.raises(ValueError, match="Invalid regex pattern"):
        RuleEngine._compile_regex("needle")


def test_regex_condition_without_precompiled_pattern(tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    cond = RuleCondition(field="user_agent", operator="regex", value="needle")
    assert engine._match_condition({"user_agent": "NEEDLE"}, cond)


def test_evaluation_preserves_rules_added_after_snapshot(monkeypatch, tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    rule = engine.create_rule(RuleCreate(name="Existing rule"))

    def evaluate(_rule):
        engine.create_rule(RuleCreate(name="Concurrent rule"))
        return [{"user_agent": "example"}], 0, None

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
