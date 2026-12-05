from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from api.config import settings
from api.main import app
from api.parsers.unified import Connection
from api.routers import http_analysis, lateral, tls
from api.services.http_analyzer import HttpAnalyzer
from api.services.lateral_movement import LateralMovementDetector
from api.services.log_store import LogStore
from api.services.tls_analyzer import TlsAnalyzer


@pytest.fixture
def analysis_api(monkeypatch):
    store = LogStore()
    monkeypatch.setattr(settings, "demo_mode", False)
    monkeypatch.setattr(settings, "api_key", "analysis-test-key")
    monkeypatch.setattr(lateral, "log_store", store)
    monkeypatch.setattr(lateral, "lateral_detector", LateralMovementDetector())
    monkeypatch.setattr(http_analysis, "http_analyzer", HttpAnalyzer())
    monkeypatch.setattr(tls, "tls_analyzer", TlsAnalyzer())
    return TestClient(app, headers={"X-API-Key": "analysis-test-key"}), store


def analyze(client, feature, collection):
    response = client.post(f"/api/v1/{feature}/analyze")
    assert response.status_code == 200
    results = client.get(f"/api/v1/{feature}/{collection}")
    assert results.status_code == 200
    rows = results.json()[collection]
    assert response.json() == {"status": "ok", "count": len(rows)}
    return rows


@pytest.mark.parametrize(("feature", "collection"), [
    ("lateral", "detections"),
    ("http", "sessions"),
    ("tls", "sessions"),
])
def test_live_analysis_with_empty_store(analysis_api, feature, collection):
    client, _ = analysis_api
    assert analyze(client, feature, collection) == []


@pytest.mark.parametrize("demo_mode", [False, True])
def test_lateral_analysis_prefers_ingested_connections(analysis_api, monkeypatch, demo_mode):
    client, store = analysis_api
    monkeypatch.setattr(settings, "demo_mode", demo_mode)
    first_seen = datetime(2026, 1, 1, tzinfo=timezone.utc)
    store.replace_logs([
        Connection(
            uid=f"smb-{i}",
            src_ip="10.1.0.1",
            src_port=41234,
            dst_ip=f"10.1.0.{i}",
            dst_port=445,
            proto="tcp",
            timestamp=first_seen + timedelta(seconds=i - 2),
            source="zeek",
        )
        for i in range(2, 7)
    ], [], [])
    detection, = analyze(client, "lateral", "detections")
    assert detection["src_ip"] == "10.1.0.1"
    assert detection["target_count"] == 5
    assert detection["services_used"] == ["SMB"]
    assert detection["first_seen"] == first_seen.isoformat()


@pytest.mark.parametrize(("feature", "collection"), [
    ("lateral", "detections"),
    ("http", "sessions"),
    ("tls", "sessions"),
])
def test_demo_analysis_and_switch_to_live(analysis_api, monkeypatch, feature, collection):
    client, _ = analysis_api
    monkeypatch.setattr(settings, "demo_mode", True)
    demo_rows = analyze(client, feature, collection)
    assert demo_rows
    if collection == "sessions":
        assert analyze(client, feature, collection) == demo_rows

    monkeypatch.setattr(settings, "demo_mode", False)
    assert analyze(client, feature, collection) == []
