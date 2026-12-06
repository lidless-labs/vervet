from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from api.config import settings
from api.main import app
from api.parsers.unified import Alert, Connection, DnsQuery
from api.routers import hosts, http_analysis, lateral, tls
from api.services.http_analyzer import HttpAnalyzer
from api.services.lateral_movement import LateralMovementDetector
from api.services.log_store import LogStore
from api.services.tls_analyzer import TlsAnalyzer


@pytest.fixture
def analysis_api(monkeypatch):
    store = LogStore()
    monkeypatch.setattr(settings, "demo_mode", False)
    monkeypatch.setattr(settings, "api_key", "analysis-test-key")
    monkeypatch.setattr(hosts, "log_store", store)
    monkeypatch.setattr(lateral, "log_store", store)
    monkeypatch.setattr(lateral, "lateral_detector", LateralMovementDetector())
    monkeypatch.setattr(http_analysis, "http_analyzer", HttpAnalyzer())
    monkeypatch.setattr(tls, "tls_analyzer", TlsAnalyzer())
    return TestClient(app, headers={"X-API-Key": "analysis-test-key"}), store


def test_host_deep_dive_keeps_fixture_counts_during_reload(analysis_api, monkeypatch):
    client, store = analysis_api
    ip = "192.0.2.10"
    peer = "198.51.100.20"
    timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    outbound = Connection(
        uid="outbound", src_ip=ip, src_port=41234, dst_ip=peer, dst_port=443,
        proto="tcp", timestamp=timestamp, source="zeek",
    )
    inbound = Connection(
        uid="inbound", src_ip=peer, src_port=41235, dst_ip=ip, dst_port=443,
        proto="tcp", timestamp=timestamp, source="zeek",
    )
    dns = DnsQuery(
        src_ip=ip, src_port=41236, dst_ip=peer, dst_port=53, query="example.com",
        timestamp=timestamp, source="zeek",
    )
    alert = Alert(
        src_ip=peer, src_port=41235, dst_ip=ip, dst_port=443, proto="tcp",
        timestamp=timestamp, signature="Fixture alert", signature_id=1,
        category="Test", severity=2, action="allowed",
    )
    store.replace_logs([outbound, inbound], [dns], [alert])

    analyze_all = hosts.UnifiedThreatEngine.analyze_all

    def analyze_after_reload(engine):
        store.replace_logs([], [], [])
        return analyze_all(engine)

    monkeypatch.setattr(hosts.UnifiedThreatEngine, "analyze_all", analyze_after_reload)
    response = client.get(f"/api/v1/hosts/{ip}/deep-dive")

    assert response.status_code == 200
    result = response.json()
    assert len(result["connections"]["outbound"]) == 1
    assert len(result["connections"]["inbound"]) == 1
    assert len(result["dns_queries"]) == 1
    assert len(result["alerts"]) == 1
    # Sessions come from the same snapshot, not the store emptied mid-request.
    assert result["sessions"]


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


def test_mode_switch_clears_cached_results_both_ways(analysis_api, monkeypatch):
    from api.routers import settings as settings_router

    client, store = analysis_api
    detector = lateral.lateral_detector
    http = http_analysis.http_analyzer
    tls_cache = tls.tls_analyzer
    monkeypatch.setattr(settings_router, "lateral_detector", detector)
    monkeypatch.setattr(settings_router, "http_analyzer", http)
    monkeypatch.setattr(settings_router, "tls_analyzer", tls_cache)
    monkeypatch.setattr(settings_router, "log_store", store)
    monkeypatch.setattr(settings_router, "_load_settings", lambda: {})
    monkeypatch.setattr(settings_router, "_save_settings", lambda _settings: None)
    monkeypatch.setattr(
        settings_router.DemoDataService, "load_into_store", lambda _self, _store: {}
    )

    for demo_mode in (True, False):
        detector.detections = ["stale"]
        http.sessions = ["stale"]
        tls_cache.sessions = ["stale"]

        response = client.put("/api/v1/settings/mode", json={"demo_mode": demo_mode})

        assert response.status_code == 200
        assert response.json()["demo_mode"] is demo_mode
        assert detector.detections == []
        assert http.sessions == []
        assert tls_cache.sessions == []
