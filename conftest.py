"""Shared defaults for in-process API tests."""
import pytest
from fastapi.testclient import TestClient

from api.config import settings


@pytest.fixture(autouse=True)
def allow_starlette_test_client(monkeypatch):
    # Starlette uses "testclient" as its synthetic peer name by default.
    monkeypatch.setattr(settings, "allow_insecure", True)

    # Use a supported Host for callers that do not specify a base URL.
    init = TestClient.__init__

    def init_with_loopback_url(self, app, base_url="http://127.0.0.1", **kwargs):
        init(self, app, base_url, **kwargs)

    monkeypatch.setattr(TestClient, "__init__", init_with_loopback_url)
