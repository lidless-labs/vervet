"""Shared defaults for in-process API tests."""
import pytest

from api.config import settings


@pytest.fixture(autouse=True)
def allow_starlette_test_client(monkeypatch):
    # Starlette uses "testclient" as its synthetic peer name by default.
    monkeypatch.setattr(settings, "allow_insecure", True)
