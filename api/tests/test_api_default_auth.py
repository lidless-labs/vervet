"""Exercise the application's API gate with unkeyed settings."""
import pytest
from fastapi.testclient import TestClient

from api.config import settings
from api.main import app


@pytest.mark.parametrize("peer, host, path, expected", [
    ("192.0.2.10", "127.0.0.1", "/api/v1/rules", 403),
    ("127.0.0.1", "127.0.0.1", "/api/v1/rules", 200),
    ("127.0.0.1", "unlisted.example", "/api/v1/rules", 403),
    ("192.0.2.10", "127.0.0.1", "/health", 200),
])
def test_default_api_auth(monkeypatch, peer, host, path, expected):
    monkeypatch.setattr(settings, "api_key", None)
    monkeypatch.setattr(settings, "allow_insecure", False)
    monkeypatch.setattr(settings, "allowed_hosts", "")

    response = TestClient(app, client=(peer, 12345)).get(path, headers={"Host": host})
    assert response.status_code == expected
