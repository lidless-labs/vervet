"""Tests for live capture service."""
import subprocess
from unittest.mock import patch, MagicMock

import pytest
from fastapi.testclient import TestClient

from api.config import settings
from api.main import app
from api.routers import capture
from api.services.live_capture import LiveCaptureService, CaptureSession


class TestCaptureSession:
    def test_default_session(self):
        session = CaptureSession(
            session_id="test-1",
            interface="eth0",
            capture_filter="",
            started_at=1700000000.0,
        )
        assert session.status == "running"
        assert session.stopped_at is None
        assert session.packet_count == 0
        assert session.error == ""

    def test_session_with_error(self):
        session = CaptureSession(
            session_id="test-2",
            interface="eth0",
            capture_filter="",
            started_at=1700000000.0,
            status="error",
            error="Permission denied",
        )
        assert session.status == "error"
        assert "Permission" in session.error


class TestCaptureService:
    def test_init(self):
        service = LiveCaptureService()
        assert isinstance(service._sessions, dict)
        assert len(service._sessions) == 0

    def test_list_sessions_empty(self):
        service = LiveCaptureService()
        sessions = service.list_sessions()
        assert sessions == []

    def test_get_nonexistent_session(self):
        service = LiveCaptureService()
        assert service.get_session("nonexistent") is None

    def test_get_pcap_path_nonexistent(self):
        service = LiveCaptureService()
        assert service.get_pcap_path("nonexistent") is None

    def test_stop_nonexistent(self):
        service = LiveCaptureService()
        assert service.stop_capture("nonexistent") is None

    @patch("api.services.live_capture.subprocess.run")
    def test_get_interfaces_returns_list(self, mock_run):
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = '[{"ifname":"eth0","operstate":"UP","mtu":1500},{"ifname":"lo","operstate":"UNKNOWN","mtu":65536}]'
        mock_run.return_value = mock_result
        service = LiveCaptureService()
        interfaces = service.get_interfaces()
        assert isinstance(interfaces, list)
        assert len(interfaces) == 2
        assert interfaces[0]["name"] == "eth0"


@pytest.mark.parametrize("payload", [
    {"max_packets": 0},
    {"max_packets": 1_000_001},
    {"max_seconds": 0},
    {"max_seconds": 3601},
    {"filter": "x" * 513},
    {"interface": "x" * 65},
])
def test_capture_request_bounds(monkeypatch, payload):
    monkeypatch.setattr(settings, "api_key", None)
    with patch.object(capture, "_get_service") as get_service:
        response = TestClient(app).post("/api/v1/capture/start", json=payload)
    assert response.status_code == 422
    get_service.assert_not_called()


@pytest.mark.parametrize("interface, expected", [("unknown", 400), ("eth0", 200), ("any", 200)])
def test_capture_request_interface(monkeypatch, interface, expected):
    monkeypatch.setattr(settings, "api_key", None)
    service = LiveCaptureService()
    monkeypatch.setattr(capture, "_capture_service", service)
    with (
        patch.object(service, "get_interfaces", return_value=[{"name": "eth0"}]),
        patch("api.services.live_capture.subprocess.Popen") as popen,
        patch("api.services.live_capture.threading.Timer"),
    ):
        popen.return_value.pid = 12345
        response = TestClient(app).post("/api/v1/capture/start", json={"interface": interface})
    assert response.status_code == expected
    if expected == 400:
        popen.assert_not_called()
    else:
        assert response.json()["interface"] == interface
        popen.assert_called_once()


@pytest.mark.parametrize("packets, seconds, expected_packets, expected_seconds", [
    (0, -1, 1, 1),
    (1_000_001, 3601, 1_000_000, 3600),
])
def test_capture_service_clamps_inputs(packets, seconds, expected_packets, expected_seconds):
    service = LiveCaptureService()
    with (
        patch("api.services.live_capture.subprocess.Popen") as popen,
        patch("api.services.live_capture.threading.Timer") as timer,
    ):
        session = service.start_capture(
            interface="i" * 65, capture_filter="f" * 513,
            max_packets=packets, max_seconds=seconds,
        )
    popen.assert_called_once_with(
        ["tcpdump", "-i", "i" * 64, "-w", session.pcap_path, "-c", str(expected_packets), "--", "f" * 512],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    timer.assert_called_once_with(expected_seconds, service._timeout_stop, args=[session.session_id])


@pytest.mark.parametrize("interfaces, expected", [
    (["lo", "enp1s0"], [
        {"name": "lo", "state": "unknown", "mtu": 0},
        {"name": "enp1s0", "state": "unknown", "mtu": 0},
    ]),
    (OSError("sysfs unavailable"), []),
])
def test_capture_interface_fallback(interfaces, expected):
    service = LiveCaptureService()
    with (
        patch("api.services.live_capture.subprocess.run", side_effect=FileNotFoundError) as run,
        patch("api.services.live_capture.os.listdir") as listdir,
    ):
        if isinstance(interfaces, OSError):
            listdir.side_effect = interfaces
        else:
            listdir.return_value = interfaces
        assert service.get_interfaces() == expected

    listdir.assert_called_once_with("/sys/class/net")
    run.assert_called_once()
