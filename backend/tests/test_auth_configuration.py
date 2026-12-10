from __future__ import annotations

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from fastapi.testclient import TestClient

from app.api.v1 import auth
from app.api.v1.auth import ApiAuthenticationConfigurationError, ApiRole
from app.api.v1.auth import require_reader
from app.api.v1.endpoints.api import router
from app.core.config import Settings
from app.main import create_app


def _settings(reader: str | None, operator: str | None) -> Settings:
    return Settings(
        _env_file=None,
        postgres_password="test-only-password",
        revokrag_reader_token=reader,
        revokrag_operator_token=operator,
    )


def _bearer(token: str) -> HTTPAuthorizationCredentials:
    return HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)


def test_identical_role_secrets_are_rejected_without_exposing_values(monkeypatch):
    token = "same-test-only-secret"
    monkeypatch.setattr(auth, "get_settings", lambda: _settings(token, token))

    with pytest.raises(ApiAuthenticationConfigurationError) as error:
        auth._configured_tokens()
    assert token not in str(error.value)

    with pytest.raises(HTTPException) as response:
        auth._authenticate(_bearer(token))
    assert response.value.status_code == 503
    assert token not in str(response.value.detail)


@pytest.mark.parametrize(
    ("reader", "operator"),
    [
        (None, "operator-test-secret"),
        ("reader-test-secret", None),
        ("", "operator-test-secret"),
        ("reader-test-secret", ""),
        ("", ""),
    ],
)
def test_missing_or_empty_role_secret_fails_closed_before_authentication(
    monkeypatch, reader, operator
):
    monkeypatch.setattr(auth, "get_settings", lambda: _settings(reader, operator))

    with pytest.raises(HTTPException) as response:
        auth._authenticate(None)
    assert response.value.status_code == 503

    with pytest.raises(HTTPException) as supplied:
        auth._authenticate(_bearer("provided-test-secret"))
    assert supplied.value.status_code == 503
    assert "provided-test-secret" not in str(supplied.value.detail)


def test_invalid_auth_configuration_returns_503_on_protected_routes(monkeypatch):
    monkeypatch.setattr(auth, "get_settings", lambda: _settings("", "operator-test-secret"))
    with TestClient(create_app()) as client:
        assert client.get("/api/v1/targets").status_code == 503
        assert client.post("/api/v1/faults", json={"acl_sync_disabled": True}).status_code == 503


def test_every_versioned_api_route_has_reader_auth_dependency():
    assert router.routes
    assert all(
        any(dependency.call is require_reader for dependency in route.dependant.dependencies)
        for route in router.routes
    )


def test_distinct_secrets_authenticate_with_separate_roles(monkeypatch):
    reader = "reader-test-secret"
    operator = "operator-test-secret"
    monkeypatch.setattr(auth, "get_settings", lambda: _settings(reader, operator))

    assert auth._authenticate(_bearer(reader)).role is ApiRole.READER
    assert auth._authenticate(_bearer(operator)).role is ApiRole.OPERATOR
    assert auth.require_reader(_bearer(reader)).role is ApiRole.READER
    assert auth.require_reader(_bearer(operator)).role is ApiRole.OPERATOR

    with pytest.raises(HTTPException) as denied:
        auth.require_operator(_bearer(reader))
    assert denied.value.status_code == 403
    assert auth.require_operator(_bearer(operator)).role is ApiRole.OPERATOR
