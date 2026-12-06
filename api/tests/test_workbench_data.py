"""Check the workbench queries against the API's response contracts."""

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from api.config import settings
from api.main import app
from api.models.threat import IndicatorType, ThreatIndicator, ThreatLevel
from api.parsers.unified import Connection
from api.routers import analysis, data, hunt
from api.services.log_store import LogStore
from api.services.unified_threat_engine import HostThreatProfile


def test_connection_correlation_filters_before_paging(monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    store = LogStore()
    for index in range(3):
        store.connections.append(Connection(
            uid=str(index),
            src_ip=f"192.0.2.{index + 1}",
            src_port=50000,
            dst_ip="198.51.100.1",
            dst_port=443,
            proto="tcp",
            timestamp=datetime(2026, 1, index + 1, tzinfo=timezone.utc),
            source="zeek",
        ))
    monkeypatch.setattr(data, "log_store", store)
    hosts = {
        conn.src_ip: HostThreatProfile(
            ip=conn.src_ip,
            score=score,
            threat_level=ThreatLevel.HIGH,
            confidence=0.9,
            alert_count=2,
            mitre_techniques={"T1071"},
        )
        for conn, score in zip(store.connections[:2], [0.6, 0.7])
    }
    monkeypatch.setattr(data.UnifiedThreatEngine, "analyze_all", lambda self: hosts)
    client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 12345))
    raw = client.get("/api/v1/data/connections", params={"limit": 1}).json()
    assert "host_threats" not in raw
    assert raw["total"] == 3

    result = client.get("/api/v1/data/connections", params={
        "correlate": "true",
        "search": "t1071",
        "severity": "high",
        "sort": "score",
        "direction": "desc",
        "limit": 1,
        "offset": 1,
    }).json()
    assert result["total"] == 2
    assert [conn["uid"] for conn in result["connections"]] == ["0"]
    assert result["host_threats"]["192.0.2.1"]["detection_count"] == 2


def test_threat_evidence_search_and_indicators(monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    indicators = [
        ThreatIndicator(
            indicator_type=IndicatorType.DOMAIN,
            value=domain,
            description="Observed domain",
            severity=ThreatLevel.HIGH,
            source="analysis",
            detection_time=1,
            log_source="dns",
            context={"confidence": confidence},
        )
        for domain, confidence in [("example.net", "0.4"), ("example.org", "0.9")]
    ]
    profile = HostThreatProfile(
        ip="192.0.2.1", score=0.7, threat_level=ThreatLevel.HIGH, confidence=0.9,
        all_indicators=indicators, mitre_techniques={"T1071"},
    )
    monkeypatch.setattr(analysis.UnifiedThreatEngine, "analyze_all", lambda self: {profile.ip: profile})
    client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 12345))
    threats = client.get("/api/v1/analysis/threats", params={"search": "example.org"}).json()
    assert threats["threats"][0]["mitre_techniques"] == ["T1071"]
    assert client.get("/api/v1/analysis/threats", params={"search": "other"}).json()["total"] == 0
    result = client.get("/api/v1/analysis/indicators", params={"limit": 1, "offset": 1}).json()
    assert result["total"] == 2
    assert [indicator["value"] for indicator in result["indicators"]] == ["example.net"]


def test_beacon_search_matches_before_limit(monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    store = LogStore()
    first_seen = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
    for index in range(12):
        for destination, port in [("198.51.100.1", 443), ("198.51.100.2", 8443)]:
            store.connections.append(Connection(
                uid=f"{destination}-{index}",
                src_ip="192.0.2.1",
                src_port=50000,
                dst_ip=destination,
                dst_port=port,
                proto="tcp",
                timestamp=datetime.fromtimestamp(first_seen + index * 600, tz=timezone.utc),
                source="zeek",
            ))
    monkeypatch.setattr(hunt, "log_store", store)
    client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 12345))
    result = client.get("/api/v1/hunt/beacons", params={"search": "8443", "min_score": 0, "limit": 1}).json()
    assert result["total"] == 1
    assert [beacon["dst_port"] for beacon in result["beacons"]] == [8443]


def test_level_sort_descending_lists_most_severe_first(monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    profiles = {
        ip: HostThreatProfile(ip=ip, score=0.5, threat_level=level, confidence=0.5)
        for ip, level in [
            ("192.0.2.1", ThreatLevel.LOW),
            ("192.0.2.2", ThreatLevel.CRITICAL),
            ("192.0.2.3", ThreatLevel.INFO),
            ("192.0.2.4", ThreatLevel.HIGH),
        ]
    }
    monkeypatch.setattr(analysis.UnifiedThreatEngine, "analyze_all", lambda self: profiles)
    client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 12345))

    desc = client.get("/api/v1/analysis/threats", params={"sort": "level", "direction": "desc"}).json()
    assert [t["level"] for t in desc["threats"]] == ["critical", "high", "low", "info"]

    asc = client.get("/api/v1/analysis/threats", params={"sort": "level", "direction": "asc"}).json()
    assert [t["level"] for t in asc["threats"]] == ["info", "low", "high", "critical"]


def test_dns_threat_techniques_appear_in_mitre_mappings():
    """DNS threats carry technique IDs only, so the consolidated per-host
    mappings must expand them, as they already do for beacons. Otherwise the
    MITRE coverage view drops every DNS-derived technique."""
    from api.services.demo_data import DemoDataService
    from api.config.mitre_framework import mitre_framework
    from api.services.unified_threat_engine import UnifiedThreatEngine

    store = LogStore()
    DemoDataService().load_into_store(store)
    profiles = UnifiedThreatEngine(store).analyze_all()

    dns_profiles = [p for p in profiles.values() if p.dns_threats]
    assert dns_profiles, "demo data must still produce DNS threats"
    for profile in dns_profiles:
        mapped = {m.technique_id for m in profile.mitre_mappings}
        known = {t for t in profile.mitre_techniques if mitre_framework.get_technique(t)}
        assert known <= mapped, (profile.ip, known - mapped)


def test_connection_threat_filters_require_correlate(monkeypatch):
    """search, severity, sort and direction only apply to correlated results,
    so passing them without correlate must fail rather than be ignored."""
    monkeypatch.setattr(settings, "api_key", None)
    monkeypatch.setattr(data, "log_store", LogStore())
    client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 12345))

    for params in ({"search": "192.0.2.1"}, {"severity": "high"}, {"sort": "entity"}, {"direction": "asc"}):
        response = client.get("/api/v1/data/connections", params=params)
        assert response.status_code == 400, params

    assert client.get("/api/v1/data/connections").status_code == 200


def test_recent_connections_sort_without_correlation(monkeypatch):
    """The Packets page lists recent connections. Sorting by last_seen needs only
    timestamps, so it must not require the correlated threat analysis."""
    from datetime import timedelta

    monkeypatch.setattr(settings, "api_key", None)
    store = LogStore()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    store.replace_logs([
        Connection(
            uid=f"c{i}", src_ip="192.0.2.10", src_port=40000 + i, dst_ip="198.51.100.20",
            dst_port=443, proto="tcp", timestamp=start + timedelta(minutes=i), source="zeek",
        )
        for i in (2, 0, 3, 1)
    ], [], [])
    monkeypatch.setattr(data, "log_store", store)
    monkeypatch.setattr(
        data, "_correlate_connections",
        lambda *_args, **_kwargs: pytest.fail("last_seen sort must not correlate"),
    )
    client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 12345))

    newest = client.get("/api/v1/data/connections", params={"sort": "last_seen", "limit": 2})
    assert newest.status_code == 200
    assert newest.json()["total"] == 4
    assert [c["uid"] for c in newest.json()["connections"]] == ["c3", "c2"]

    oldest = client.get(
        "/api/v1/data/connections",
        params={"sort": "last_seen", "direction": "asc", "limit": 2, "offset": 1},
    )
    assert [c["uid"] for c in oldest.json()["connections"]] == ["c1", "c2"]


def test_analysis_survives_fast_flux_and_unsized_long_connections(monkeypatch):
    """Fast-flux results carried no src_ip, and Zeek can leave a long
    connection's received byte count empty. Neither may crash the unified engine,
    which every workbench page depends on."""
    from datetime import timedelta

    from api.parsers.unified import DnsQuery
    from api.services.dns_analyzer import DnsAnalyzer
    from api.services.unified_threat_engine import UnifiedThreatEngine

    store = LogStore()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for index in range(12):
        store._add_dns_query(DnsQuery(
            timestamp=start + timedelta(minutes=12 * index),
            src_ip="192.0.2.20",
            src_port=53000 + index,
            dst_ip="198.51.100.53",
            dst_port=53,
            query="flux.example.com",
            qtype="A",
            answers=[f"203.0.113.{index + 1}"],
            source="zeek",
        ))
    store._add_connection(Connection(
        uid="long",
        src_ip="192.0.2.30",
        src_port=50000,
        dst_ip="198.51.100.9",
        dst_port=443,
        proto="tcp",
        duration=6 * 3600.0,
        bytes_sent=5_000_000_000,
        bytes_recv=None,
        timestamp=start,
        source="zeek",
    ))

    # Preconditions: both shapes must actually be produced.
    assert DnsAnalyzer().detect_fast_flux(store.dns_queries)
    profiles = UnifiedThreatEngine(store).analyze_all()
    assert profiles["192.0.2.20"].dns_threats
    assert profiles["192.0.2.30"].long_connections

    monkeypatch.setattr(settings, "api_key", None)
    monkeypatch.setattr(data, "log_store", store)
    client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 12345))
    response = client.get("/api/v1/data/connections", params={"correlate": "true"})
    assert response.status_code == 200
