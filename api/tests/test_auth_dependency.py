"""Offline contracts for the API key dependency and comparison helper."""
from typing import Annotated
from unittest.mock import patch

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from api.config import Settings, settings
from api.dependencies.auth import _secure_compare, api_key_auth


@pytest.fixture
def protected_app():
    app = FastAPI()

    @app.get("/example")
    async def protected(key: Annotated[str, Depends(api_key_auth)]):
        return {"authorized": True, "development": key == "dev-mode"}

    return app


@pytest.mark.parametrize("configured, supplied, expected", [
    (None, None, 200),
    ("", None, 200),
    (None, "example-unused", 200),
    ("example-key", None, 401),
    ("example-key", "example-wrong", 401),
    ("example-key", "example-key", 200),
    ("example-key", "", 401),
])
def test_authentication_contract(monkeypatch, protected_app, configured, supplied, expected):
    monkeypatch.setattr(settings, "allow_insecure", False)
    monkeypatch.setattr(settings, "api_key", configured)
    headers = {"Host": "service.example" if configured else "127.0.0.1"}
    if supplied is not None:
        headers["X-API-Key"] = supplied
    host = "192.0.2.10" if configured else "127.0.0.1"
    if configured:
        headers["Forwarded"] = "for=192.0.2.11"
    response = TestClient(protected_app, client=(host, 12345)).get("/example", headers=headers)
    assert response.status_code == expected
    if expected == 200:
        assert response.json() == {"authorized": True, "development": not bool(configured)}
    else:
        assert response.headers["WWW-Authenticate"] == "ApiKey"
        assert response.json()["detail"] == (
            "Missing API key. Provide X-API-Key header." if not supplied else "Invalid API key."
        )


@pytest.mark.parametrize("host, headers, expected", [
    ("127.0.0.1", {}, 200),
    ("::1", {}, 200),
    ("::ffff:127.0.0.1", {}, 200),
    ("192.0.2.10", {}, 403),
    ("testclient", {}, 403),
    ("127.0.0.1", {"X-Forwarded-For": "192.0.2.10"}, 403),
    ("127.0.0.1", {"Forwarded": "for=192.0.2.10"}, 403),
    ("127.0.0.1", {"X-Real-IP": ""}, 403),
    ("127.0.0.1", {"CF-Connecting-IP": "192.0.2.10"}, 403),
    ("127.0.0.1", {"True-Client-IP": "192.0.2.10"}, 403),
    ("127.0.0.1", {"X-Client-IP": "192.0.2.10"}, 403),
    ("127.0.0.1", {"X-Original-Forwarded-For": "192.0.2.10"}, 403),
    ("127.0.0.1", {"Via": "1.1 proxy.example"}, 403),
    ("127.0.0.1", {"Host": "LOCALHOST:8000"}, 200),
    ("::1", {"Host": "[::1]:8000"}, 200),
])
def test_no_key_default(monkeypatch, protected_app, host, headers, expected):
    monkeypatch.delenv("VERVET_ALLOW_INSECURE", raising=False)
    monkeypatch.setattr("api.dependencies.auth.settings", Settings(api_key=None))
    headers = {"Host": "127.0.0.1", **headers}
    response = TestClient(protected_app, client=(host, 12345)).get("/example", headers=headers)
    assert response.status_code == expected
    if expected == 403:
        assert "VERVET_API_KEY" in response.json()["detail"]
        assert "VERVET_ALLOW_INSECURE=true" in response.json()["detail"]


def test_no_key_insecure_override(monkeypatch, protected_app):
    monkeypatch.setenv("VERVET_ALLOW_INSECURE", "true")
    monkeypatch.setenv("VERVET_ALLOWED_HOSTS", " , lan.example, Proxy.EXAMPLE ")
    monkeypatch.setattr("api.dependencies.auth.settings", Settings(api_key=None))
    client = TestClient(protected_app, client=("192.0.2.10", 12345))
    assert client.get("/example", headers={
        "X-Forwarded-For": "192.0.2.11", "Host": "127.0.0.1",
    }).status_code == 200
    assert client.get("/example", headers={"Host": "proxy.example:8000"}).status_code == 200
    response = client.get("/example", headers={"Host": "unlisted.example"})
    assert response.status_code == 403
    assert "VERVET_ALLOWED_HOSTS" in response.json()["detail"]


@pytest.mark.parametrize("left, right, expected", [
    ("example", "example", True),
    ("example", "different", False),
    ("example", "example-longer", False),
    ("", "", True),
    ("", "example", False),
    ("éxample", "éxample", True),
    ("éxample", "example", False),
])
def test_secure_comparison_values(left, right, expected):
    assert _secure_compare(left, right) is expected


def test_secure_comparison_uses_constant_time_primitive():
    with patch("hmac.compare_digest", return_value=True) as compare:
        assert _secure_compare("éxample", "éxample") is True
    compare.assert_called_once_with("éxample".encode(), "éxample".encode())
