"""Environment-configured bearer authentication for the local workbench API."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import hmac

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import get_settings

_bearer = HTTPBearer(auto_error=False, scheme_name="RevokRAGBearer")


class ApiRole(StrEnum):
    READER = "reader"
    OPERATOR = "operator"


@dataclass(frozen=True)
class ApiPrincipal:
    role: ApiRole


class ApiAuthenticationConfigurationError(RuntimeError):
    """Raised when role credentials are absent, empty, or not distinct."""


def _configured_tokens() -> tuple[str, str]:
    settings = get_settings()
    reader_secret = settings.revokrag_reader_token
    operator_secret = settings.revokrag_operator_token
    reader = reader_secret.get_secret_value() if reader_secret else ""
    operator = operator_secret.get_secret_value() if operator_secret else ""
    if not reader or not operator:
        raise ApiAuthenticationConfigurationError(
            "Reader and operator authentication secrets must both be configured"
        )
    if hmac.compare_digest(reader.encode("utf-8"), operator.encode("utf-8")):
        raise ApiAuthenticationConfigurationError(
            "Reader and operator authentication secrets must be distinct"
        )
    return reader, operator


def _unauthenticated() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _authenticate(credentials: HTTPAuthorizationCredentials | None) -> ApiPrincipal:
    try:
        reader_token, operator_token = _configured_tokens()
    except ApiAuthenticationConfigurationError:
        # Fail closed before examining a supplied token. Never include configured values.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication configuration is invalid",
        ) from None

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthenticated()

    supplied = credentials.credentials
    # Compare both configured credentials where present; never log or return tokens.
    supplied_bytes = supplied.encode("utf-8")
    is_operator = hmac.compare_digest(supplied_bytes, operator_token.encode("utf-8"))
    is_reader = hmac.compare_digest(supplied_bytes, reader_token.encode("utf-8"))
    if is_operator:
        return ApiPrincipal(ApiRole.OPERATOR)
    if is_reader:
        return ApiPrincipal(ApiRole.READER)
    raise _unauthenticated()


def require_reader(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> ApiPrincipal:
    """Accept either configured role for read-only endpoints.

    Target queries are operator-only: they can fill or replay target caches and
    take the shared operation lock, so they change state like grant, revoke,
    reset and fault injection do.
    """
    return _authenticate(credentials)


def require_operator(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> ApiPrincipal:
    """Require the operator credential for state-changing API operations."""
    principal = _authenticate(credentials)
    if principal.role is not ApiRole.OPERATOR:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operator role required",
        )
    return principal
