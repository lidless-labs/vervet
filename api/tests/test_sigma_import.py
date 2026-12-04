"""API contracts for Sigma import validation."""
import pytest
from fastapi.testclient import TestClient

from api.config import settings
from api.main import app
from api.routers import sigma
from api.services.rule_engine import RuleEngine


def _sigma_content(title, pattern):
    return f"""
title: {title}
detection:
  selection:
    UserAgent|re: '{pattern}'
  condition: selection
"""


@pytest.mark.parametrize("pattern", ["[", "a" * 201])
def test_sigma_import_rejects_invalid_regex(monkeypatch, tmp_path, pattern):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    monkeypatch.setattr(sigma, "rule_engine", engine)
    monkeypatch.setattr(settings, "api_key", None)
    response = TestClient(app, base_url="http://127.0.0.1").post(
        "/api/v1/sigma/import",
        files={"file": ("invalid.yml", _sigma_content("Invalid rule", pattern))},
    )

    assert response.status_code == 400
    assert "invalid.yml" in response.json()["detail"]
    assert engine.list_rules() == []


def test_sigma_batch_skips_invalid_regex(monkeypatch, tmp_path):
    engine = RuleEngine(str(tmp_path / "rules.json"))
    monkeypatch.setattr(sigma, "rule_engine", engine)
    monkeypatch.setattr(settings, "api_key", None)
    response = TestClient(app, base_url="http://127.0.0.1").post(
        "/api/v1/sigma/import-batch",
        files=[
            ("files", ("invalid.yml", _sigma_content("Invalid rule", "["))),
            ("files", ("valid.yml", _sigma_content("Valid rule", "needle"))),
        ],
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["imported_count"] == 1
    assert len(payload["skipped"]) == 1
    assert payload["skipped"][0]["filename"] == "invalid.yml"
    assert "Invalid regex pattern" in payload["skipped"][0]["reason"]
    assert [rule.name for rule in engine.list_rules()] == ["Valid rule"]
