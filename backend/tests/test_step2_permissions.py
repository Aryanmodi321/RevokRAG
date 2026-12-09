import uuid

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.core.faults import FaultState, get_fault_state
from app.core.run_lock import OperationConflict, RunLock, get_run_lock
from app.db.base import Base
from app.models import Document, Permission, User
from app.permissions import AuthorizationUnavailable, PermissionManager


@pytest.fixture
def db_session():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as session:
        yield session
    engine.dispose()


@pytest.fixture
def permission_setup(db_session):
    user = User(name="Alice")
    document = Document(title="Confidential Project Falcon", content="synthetic content")
    db_session.add_all([user, document])
    db_session.commit()
    run_lock = RunLock()
    return user, document, PermissionManager(db_session, FaultState(), run_lock), run_lock


def test_permission_grant_check_and_allowed_documents(permission_setup):
    user, document, manager, _ = permission_setup

    grant = manager.grant(user.id, document.id)

    assert grant.is_active is True
    assert grant.revoked_at is None
    assert manager.check(user.id, document.id) is True
    assert manager.allowed_document_ids(user.id) == [document.id]


def test_revoke_marks_active_row_inactive_and_preserves_history(permission_setup, db_session):
    user, document, manager, _ = permission_setup
    grant = manager.grant(user.id, document.id)

    revoked = manager.revoke(user.id, document.id)

    assert revoked is not None
    assert revoked.id == grant.id
    assert revoked.is_active is False
    assert revoked.revoked_at is not None
    assert manager.check(user.id, document.id) is False
    assert manager.allowed_document_ids(user.id) == []
    assert db_session.scalar(select(Permission).where(Permission.id == grant.id)) is not None


def test_regrant_creates_new_row_and_keeps_revoked_row(permission_setup, db_session):
    user, document, manager, _ = permission_setup
    original = manager.grant(user.id, document.id)
    manager.revoke(user.id, document.id)

    replacement = manager.grant(user.id, document.id)
    history = list(
        db_session.scalars(
            select(Permission).where(
                Permission.user_id == user.id,
                Permission.document_id == document.id,
            )
        )
    )

    assert replacement.id != original.id
    assert len(history) == 2
    assert sum(row.is_active for row in history) == 1
    assert next(row for row in history if row.id == original.id).revoked_at is not None


def test_partial_unique_index_rejects_two_active_rows(permission_setup, db_session):
    user, document, manager, _ = permission_setup
    manager.grant(user.id, document.id)
    db_session.add(Permission(user_id=user.id, document_id=document.id, is_active=True))

    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_authorization_outage_raises_typed_error(permission_setup):
    user, document, manager, _ = permission_setup
    manager._fault_state.authorization_unavailable = True

    with pytest.raises(AuthorizationUnavailable):
        manager.check(user.id, document.id)
    with pytest.raises(AuthorizationUnavailable):
        manager.allowed_document_ids(user.id)
    with pytest.raises(AuthorizationUnavailable):
        manager.grant(user.id, document.id)
    with pytest.raises(AuthorizationUnavailable):
        manager.revoke(user.id, document.id)


def test_authorization_store_errors_raise_typed_error():
    class BrokenSession:
        def scalars(self, statement):
            raise OperationalError("SELECT", {}, RuntimeError("database unavailable"))

    manager = PermissionManager(BrokenSession(), FaultState())
    with pytest.raises(AuthorizationUnavailable):
        manager.allowed_document_ids(uuid.uuid4())


def test_fault_state_dependency_is_a_single_shared_instance():
    shared = get_fault_state()
    original_auth = shared.authorization_unavailable
    original_sync = shared.vector_acl_sync_disabled
    try:
        shared.authorization_unavailable = True
        shared.vector_acl_sync_disabled = True
        assert get_fault_state() is shared
        assert get_fault_state().authorization_unavailable is True
        assert get_fault_state().vector_acl_sync_disabled is True
    finally:
        shared.authorization_unavailable = original_auth
        shared.vector_acl_sync_disabled = original_sync


def test_permission_mutation_conflicts_with_active_battery(permission_setup):
    user, document, manager, run_lock = permission_setup

    with run_lock.battery():
        with pytest.raises(OperationConflict):
            manager.grant(user.id, document.id)
        with pytest.raises(OperationConflict):
            manager.revoke(user.id, document.id)


def test_run_lock_dependency_is_a_single_shared_instance():
    assert get_run_lock() is get_run_lock()
