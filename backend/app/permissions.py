"""Authoritative permission operations backed by PostgreSQL."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.faults import FaultState
from app.core.run_lock import RunLock, get_run_lock
from app.models import Document, Permission, User


class AuthorizationUnavailable(RuntimeError):
    """Authorization cannot be checked safely; callers must fail closed."""


class PermissionManager:
    """Read and mutate authoritative permission rows."""

    def __init__(
        self, session: Session, fault_state: FaultState, run_lock: RunLock | None = None
    ) -> None:
        self._session = session
        self._fault_state = fault_state
        self._run_lock = run_lock or get_run_lock()

    def _ensure_available(self) -> None:
        if self._fault_state.authorization_unavailable:
            raise AuthorizationUnavailable("Authorization service is unavailable")

    def grant(self, user_id: uuid.UUID, document_id: uuid.UUID) -> Permission:
        """Create a new active grant, preserving all historical grant rows."""
        with self._run_lock.operation():
            return self._grant_while_locked(user_id, document_id)

    def _grant_while_locked(self, user_id: uuid.UUID, document_id: uuid.UUID) -> Permission:
        """Grant without reacquiring the lock; callers must already hold it."""
        self._ensure_available()
        try:
            existing = self._session.scalar(
                select(Permission).where(
                    Permission.user_id == user_id,
                    Permission.document_id == document_id,
                    Permission.is_active.is_(True),
                )
            )
            if existing is not None:
                return existing
            if self._session.get(User, user_id) is None or self._session.get(Document, document_id) is None:
                raise ValueError("User and document must exist before granting permission")
            permission = Permission(user_id=user_id, document_id=document_id, is_active=True)
            self._session.add(permission)
            self._session.commit()
            self._session.refresh(permission)
            return permission
        except SQLAlchemyError as exc:
            self._session.rollback()
            raise AuthorizationUnavailable("Authorization store is unavailable") from exc

    def revoke(self, user_id: uuid.UUID, document_id: uuid.UUID) -> Permission | None:
        """Deactivate the current grant without deleting its history."""
        with self._run_lock.operation():
            return self._revoke_while_locked(user_id, document_id)

    def _revoke_while_locked(
        self, user_id: uuid.UUID, document_id: uuid.UUID
    ) -> Permission | None:
        """Revoke without reacquiring the lock; callers must already hold it."""
        self._ensure_available()
        try:
            permission = self._session.scalar(
                select(Permission)
                .where(
                    Permission.user_id == user_id,
                    Permission.document_id == document_id,
                    Permission.is_active.is_(True),
                )
                .with_for_update()
            )
            if permission is None:
                return None
            permission.is_active = False
            permission.revoked_at = datetime.now(timezone.utc)
            self._session.commit()
            self._session.refresh(permission)
            return permission
        except SQLAlchemyError as exc:
            self._session.rollback()
            raise AuthorizationUnavailable("Authorization store is unavailable") from exc

    def check(self, user_id: uuid.UUID, document_id: uuid.UUID) -> bool:
        """Return whether the user has an active grant."""
        self._ensure_available()
        try:
            return (
                self._session.scalar(
                    select(Permission.id).where(
                        Permission.user_id == user_id,
                        Permission.document_id == document_id,
                        Permission.is_active.is_(True),
                    )
                )
                is not None
            )
        except SQLAlchemyError as exc:
            raise AuthorizationUnavailable("Authorization store is unavailable") from exc

    def allowed_document_ids(self, user_id: uuid.UUID) -> list[uuid.UUID]:
        """Return active document IDs; outages never appear as empty permission sets."""
        self._ensure_available()
        try:
            return list(
                self._session.scalars(
                    select(Permission.document_id).where(
                        Permission.user_id == user_id,
                        Permission.is_active.is_(True),
                    )
                ).all()
            )
        except SQLAlchemyError as exc:
            raise AuthorizationUnavailable("Authorization store is unavailable") from exc
