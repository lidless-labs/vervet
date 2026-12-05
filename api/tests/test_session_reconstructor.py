"""Tests for session reconstruction logic."""
from unittest.mock import MagicMock
from dataclasses import dataclass

from api.services.session_reconstructor import SessionReconstructor


@dataclass
class MockConnection:
    src_ip: str = "203.0.113.1"
    dst_ip: str = "192.0.2.1"
    src_port: int = 49000
    dst_port: int = 443
    proto: str = "tcp"
    service: str = "ssl"
    timestamp: float = 1700000000.0
    duration: float = 1.5
    bytes_sent: int = 1000
    bytes_recv: int = 5000
    uid: str = "test-uid"


@dataclass
class MockDnsQuery:
    src_ip: str = "203.0.113.1"
    query: str = "example.com"
    query_type: str = "A"
    timestamp: float = 1700000000.0


class TestSessionGrouping:
    def _make_store(self, connections, dns_queries=None, alerts=None):
        store = MagicMock()
        store.connections = connections
        store.dns_queries = dns_queries or []
        store.alerts = alerts or []
        return store

    def test_single_session(self):
        """Connections within gap window form one session."""
        conns = [
            MockConnection(timestamp=1700000000.0),
            MockConnection(timestamp=1700000060.0),
            MockConnection(timestamp=1700000120.0),
        ]
        store = self._make_store(conns)
        reconstructor = SessionReconstructor(store, gap_seconds=300)
        sessions = reconstructor.reconstruct_all()
        assert len(sessions) == 1
        assert sessions[0].connection_count == 3

    def test_gap_splits_sessions(self):
        """Connections separated by > gap_seconds form separate sessions."""
        conns = [
            MockConnection(timestamp=1700000000.0),
            MockConnection(timestamp=1700000060.0),
            MockConnection(timestamp=1700001000.0),  # 1000s gap > 300s
        ]
        store = self._make_store(conns)
        reconstructor = SessionReconstructor(store, gap_seconds=300)
        sessions = reconstructor.reconstruct_all()
        assert len(sessions) == 2

    def test_different_ip_pairs(self):
        """Different IP pairs form separate sessions."""
        conns = [
            MockConnection(src_ip="203.0.113.1", dst_ip="192.0.2.1", timestamp=1700000000.0),
            MockConnection(src_ip="203.0.113.2", dst_ip="192.0.2.2", timestamp=1700000000.0),
        ]
        store = self._make_store(conns)
        reconstructor = SessionReconstructor(store, gap_seconds=300)
        sessions = reconstructor.reconstruct_all()
        assert len(sessions) == 2

    def test_bidirectional_grouping(self):
        """A->B and B->A go into the same session."""
        conns = [
            MockConnection(src_ip="203.0.113.1", dst_ip="192.0.2.1", timestamp=1700000000.0),
            MockConnection(src_ip="192.0.2.1", dst_ip="203.0.113.1", timestamp=1700000060.0),
        ]
        store = self._make_store(conns)
        reconstructor = SessionReconstructor(store, gap_seconds=300)
        sessions = reconstructor.reconstruct_all()
        assert len(sessions) == 1
        assert sessions[0].connection_count == 2

    def test_byte_totals(self):
        """Byte totals are summed correctly."""
        conns = [
            MockConnection(bytes_sent=1000, bytes_recv=2000, timestamp=1700000000.0),
            MockConnection(bytes_sent=3000, bytes_recv=4000, timestamp=1700000060.0),
        ]
        store = self._make_store(conns)
        reconstructor = SessionReconstructor(store, gap_seconds=300)
        sessions = reconstructor.reconstruct_all()
        assert sessions[0].total_bytes_sent == 4000
        assert sessions[0].total_bytes_recv == 6000

    def test_dns_enrichment(self):
        """DNS queries are attached to matching sessions."""
        conns = [MockConnection(timestamp=1700000000.0)]
        dns = [MockDnsQuery(src_ip="203.0.113.1", timestamp=1700000010.0)]
        store = self._make_store(conns, dns_queries=dns)
        reconstructor = SessionReconstructor(store, gap_seconds=300)
        sessions = reconstructor.reconstruct_all()
        assert sessions[0].dns_query_count == 1

    def test_session_id_deterministic(self):
        """Same inputs produce same session ID."""
        conns = [MockConnection(timestamp=1700000000.0)]
        store = self._make_store(conns)
        r1 = SessionReconstructor(store, gap_seconds=300)
        r2 = SessionReconstructor(store, gap_seconds=300)
        s1 = r1.reconstruct_all()
        s2 = r2.reconstruct_all()
        assert s1[0].session_id == s2[0].session_id


class TestSuspiciousFlags:
    def _make_store(self, connections):
        store = MagicMock()
        store.connections = connections
        store.dns_queries = []
        store.alerts = []
        return store

    def test_large_transfer_flag(self):
        """Sessions with >10MB get flagged."""
        conns = [MockConnection(bytes_sent=11_000_000, bytes_recv=0, timestamp=1700000000.0)]
        store = self._make_store(conns)
        sessions = SessionReconstructor(store).reconstruct_all()
        assert "large_transfer" in sessions[0].flags

    def test_rapid_connections_flag(self):
        """Many connections in short time get flagged."""
        conns = [MockConnection(timestamp=1700000000.0 + i * 0.5) for i in range(60)]
        store = self._make_store(conns)
        sessions = SessionReconstructor(store).reconstruct_all()
        assert "rapid_connections" in sessions[0].flags

    def test_beaconing_detection(self):
        """Regular interval connections get flagged as beaconing."""
        # 10 connections at exactly 60-second intervals
        conns = [MockConnection(timestamp=1700000000.0 + i * 60) for i in range(10)]
        store = self._make_store(conns)
        sessions = SessionReconstructor(store).reconstruct_all()
        assert "beaconing_pattern" in sessions[0].flags


class TestUnifiedModels:
    """Run against the real Connection, DnsQuery and Alert models.

    The mocks above use float timestamps. The loaded data uses datetimes,
    ``qtype`` and top-level alert fields.
    """

    def _store(self):
        from datetime import datetime, timedelta, timezone

        from api.parsers.unified import Alert, Connection, DnsQuery
        from api.services.log_store import LogStore

        base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        store = LogStore()
        for i in range(6):
            store._add_connection(Connection(
                uid=f"c{i}", src_ip="192.0.2.10", src_port=50000 + i,
                dst_ip="198.51.100.7", dst_port=443, proto="tcp", service="ssl",
                duration=2.0, bytes_sent=100, bytes_recv=200,
                timestamp=base + timedelta(seconds=60 * i), source="zeek",
            ))
        store._add_connection(Connection(
            uid="later", src_ip="192.0.2.10", src_port=51000,
            dst_ip="198.51.100.7", dst_port=443, proto="tcp",
            timestamp=base + timedelta(hours=2), source="zeek",
        ))
        store._add_dns_query(DnsQuery(
            timestamp=base + timedelta(seconds=30), src_ip="192.0.2.10", src_port=53000,
            dst_ip="192.0.2.53", dst_port=53, query="c2.example", qtype="TXT", source="zeek",
        ))
        store._add_alert(Alert(
            timestamp=base + timedelta(seconds=90), src_ip="192.0.2.10", src_port=50001,
            dst_ip="198.51.100.7", dst_port=443, proto="TCP", signature="ET MALWARE test beacon",
            signature_id=2000001, category="A Network Trojan was detected", severity=1,
            action="allowed",
        ))
        return store, base

    def test_datetime_timestamps_split_sessions(self):
        store, base = self._store()
        sessions = SessionReconstructor(store, gap_seconds=300).reconstruct_all()

        assert len(sessions) == 2
        first = min(sessions, key=lambda s: s.start_time)
        assert first.start_time == base.timestamp()
        assert first.end_time == base.timestamp() + 300 + 2.0
        assert first.connection_count == 6

    def test_dns_uses_qtype(self):
        store, _ = self._store()
        sessions = SessionReconstructor(store, gap_seconds=300).reconstruct_all()

        dns_events = [e for s in sessions for e in s.events if e.event_type == "dns"]
        assert len(dns_events) == 1
        assert dns_events[0].summary == "DNS TXT: c2.example"
        assert dns_events[0].details["query_type"] == "TXT"

    def test_naive_datetime_is_read_as_utc(self):
        from datetime import datetime, timezone

        from api.services.session_reconstructor import _epoch

        naive = datetime(2026, 1, 1, 12, 0)
        assert _epoch(naive) == naive.replace(tzinfo=timezone.utc).timestamp()

    def test_alert_severity_zero_is_kept(self):
        from datetime import timedelta

        from api.parsers.unified import Alert

        store, base = self._store()
        store.alerts = []
        store._add_alert(Alert(
            timestamp=base + timedelta(seconds=90), src_ip="192.0.2.10", src_port=50001,
            dst_ip="198.51.100.7", dst_port=443, proto="TCP", signature="",
            signature_id=1, category="", severity=0, action="allowed",
        ))
        sessions = SessionReconstructor(store, gap_seconds=300).reconstruct_all()

        alert_events = [e for s in sessions for e in s.events if e.event_type == "alert"]
        assert len(alert_events) == 1
        assert alert_events[0].summary == "Unknown alert"
        assert alert_events[0].details["severity"] == 0

    def test_alert_uses_top_level_fields(self):
        store, _ = self._store()
        sessions = SessionReconstructor(store, gap_seconds=300).reconstruct_all()

        alert_events = [e for s in sessions for e in s.events if e.event_type == "alert"]
        assert len(alert_events) == 1
        assert alert_events[0].summary == "ET MALWARE test beacon"
        assert alert_events[0].severity == "critical"
        assert alert_events[0].details["category"] == "A Network Trojan was detected"
