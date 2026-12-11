import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.main import app


class _BrokenSession:
    def execute(self, *args, **kwargs):
        raise OperationalError("SELECT 1", {}, Exception("secret-host-detail"))

    def close(self) -> None:
        pass


def _client_with(session_factory) -> TestClient:
    def override():
        s = session_factory()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override
    return TestClient(app)


@pytest.fixture(autouse=True)
def _clear_overrides():
    yield
    app.dependency_overrides.clear()


def test_health_unhealthy_database_returns_503():
    resp = _client_with(_BrokenSession).get("/health")
    assert resp.status_code == 503
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["components"] == {"application": "healthy", "database": "unhealthy"}
    assert "secret-host-detail" not in resp.text  # no internals leaked


def _real_pg_url() -> str | None:
    return os.environ.get("TEST_DATABASE_URL")


@pytest.mark.skipif(_real_pg_url() is None, reason="TEST_DATABASE_URL not set")
def test_health_and_connection_against_real_postgres():
    engine = create_engine(_real_pg_url())
    assert engine.connect().execute(text("SELECT 1")).scalar() == 1
    resp = _client_with(lambda: Session(engine)).get("/health")
    assert resp.status_code == 200
    assert resp.json() == {
        "status": "ok",
        "components": {"application": "healthy", "database": "healthy"},
        "oracle_login": "shared",
    }


def test_get_db_dependency_wired_to_unreachable_postgres_returns_503(monkeypatch):
    """No override: the real get_db path against a closed port must report 503."""
    from app.core.config import get_settings
    from app.db import session as session_mod

    monkeypatch.setenv("POSTGRES_PORT", "1")
    monkeypatch.setenv("POSTGRES_HOST", "127.0.0.1")
    get_settings.cache_clear()
    session_mod._engine = None
    session_mod._session_factory = None
    try:
        resp = TestClient(app).get("/health")
        assert resp.status_code == 503
        assert resp.json()["components"]["database"] == "unhealthy"
    finally:
        get_settings.cache_clear()
        session_mod._engine = None
        session_mod._session_factory = None
