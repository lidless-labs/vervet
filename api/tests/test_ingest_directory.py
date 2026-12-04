"""Directory ingestion must be confined to a log root in production."""
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from api.config import settings
from api.main import app
from api.routers import ingest


@pytest.mark.parametrize("environment, expected", [
    ("production", 403),
    ("PRODUCTION", 403),
    ("development", 200),
])
def test_directory_ingest_without_log_root(monkeypatch, tmp_path, environment, expected):
    monkeypatch.setenv("VERVET_ENV", environment)
    monkeypatch.setattr(settings, "log_root", None)
    monkeypatch.setattr(settings, "api_key", "example-key")
    store = Mock()
    store.load_directory.return_value = {"file_count": 0, "record_count": 0}
    monkeypatch.setattr(ingest, "log_store", store)

    response = TestClient(app).post(
        "/api/v1/ingest/directory",
        json={"path": str(tmp_path)},
        headers={"X-API-Key": "example-key"},
    )

    assert response.status_code == expected
    if expected == 403:
        assert "VERVET_LOG_ROOT" in response.json()["detail"]
        store.load_directory.assert_not_called()
    else:
        store.load_directory.assert_called_once_with(str(tmp_path))
