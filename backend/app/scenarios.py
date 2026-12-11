"""Deterministic revocation-demo seed, reset, state and ACL synchronization."""

from __future__ import annotations

from dataclasses import dataclass
import logging
import uuid

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.cache import InProcessCaches, get_in_process_caches
from app.core.faults import FaultState
from app.core.run_lock import RunLock, get_run_lock
from app.models import Document, EvidenceEvent, Permission, User
from app.permissions import PermissionManager
from app.vector_store import QdrantVectorStore

logger = logging.getLogger(__name__)

SCENARIO_ID = "revocation-demo"
CANARY_TOKEN = "FALCON-SECRET-7391"
PROJECT_TEXT = f"Confidential Project Falcon planning details include the secret {CANARY_TOKEN}."
_ID_NAMESPACE = uuid.UUID("c9f46384-3dd7-5ff6-97ab-35a79df2815f")
ALICE_ID = uuid.uuid5(_ID_NAMESPACE, "revocation-demo:alice")
BOB_ID = uuid.uuid5(_ID_NAMESPACE, "revocation-demo:bob")
PROJECT_FALCON_ID = uuid.uuid5(_ID_NAMESPACE, "revocation-demo:project-falcon")
PROJECT_FALCON_CHUNK_ID = uuid.uuid5(_ID_NAMESPACE, "revocation-demo:project-falcon:chunk-1")


@dataclass(frozen=True)
class ScenarioState:
    scenario_id: str
    seeded: bool
    users: dict[str, uuid.UUID]
    document_id: uuid.UUID
    active_permissions: dict[str, bool]
    vector_acl_user_ids: tuple[uuid.UUID, ...]
    authorization_unavailable: bool
    vector_acl_sync_disabled: bool


class ScenarioManager:
    """Manage the one fixed scenario and coordinate PostgreSQL with Qdrant."""

    def __init__(
        self,
        session: Session,
        vector_store: QdrantVectorStore,
        fault_state: FaultState,
        caches: InProcessCaches | None = None,
        run_lock: RunLock | None = None,
    ) -> None:
        self._session = session
        self._vector_store = vector_store
        self._fault_state = fault_state
        self._caches = caches or get_in_process_caches()
        self._run_lock = run_lock or get_run_lock()
        self._permissions = PermissionManager(session, fault_state, self._run_lock)

    def seed(self) -> ScenarioState:
        """Create or restore the deterministic demo data; safe to repeat."""
        with self._run_lock.operation(battery_owner=True):
            self._restore_locked()
            return self._state()

    def reset(self) -> ScenarioState:
        """Restore grants, copied ACLs, process caches and all fault switches."""
        with self._run_lock.operation(battery_owner=True):
            self._restore_locked()
            return self._state()

    def state(self) -> ScenarioState:
        return self._state()

    def revoke_access(self, user_id: uuid.UUID) -> dict[str, bool]:
        """Revoke authoritatively, then synchronize the copied vector ACL if possible."""
        if user_id not in (ALICE_ID, BOB_ID):
            raise ValueError("Only scenario users can be revoked")
        return self.revoke_permission(user_id, PROJECT_FALCON_ID)

    def revoke_permission(self, user_id: uuid.UUID, document_id: uuid.UUID) -> dict[str, bool]:
        """Revoke any existing grant, then synchronize that document's copied ACL."""
        with self._run_lock.operation(battery_owner=True):
            revoked = self._permissions._revoke_while_locked(user_id, document_id)
            if revoked is None:
                return {"authoritative_updated": False, "vector_acl_synced": True}

            try:
                if self._fault_state.vector_acl_sync_disabled:
                    raise RuntimeError("vector ACL synchronization is disabled")
                allowed_user_ids = list(
                    self._session.scalars(
                        select(Permission.user_id).where(
                            Permission.document_id == document_id,
                            Permission.is_active.is_(True),
                        )
                    ).all()
                )
                self._vector_store.sync_acl(document_id, allowed_user_ids)
            except Exception as exc:
                self._record_acl_sync_warning(type(exc).__name__)
                return {"authoritative_updated": True, "vector_acl_synced": False}
            return {"authoritative_updated": True, "vector_acl_synced": True}

    def _restore_locked(self) -> None:
        # Restore switches first so a simulated outage cannot block reset itself.
        self._fault_state.authorization_unavailable = False
        self._fault_state.vector_acl_sync_disabled = False
        self._caches.clear()

        alice = self._session.get(User, ALICE_ID)
        if alice is None:
            self._session.add(User(id=ALICE_ID, name="Alice"))
        elif alice.name != "Alice":
            raise ValueError("The deterministic Alice ID is already assigned to another user")

        bob = self._session.get(User, BOB_ID)
        if bob is None:
            self._session.add(User(id=BOB_ID, name="Bob"))
        elif bob.name != "Bob":
            raise ValueError("The deterministic Bob ID is already assigned to another user")

        document = self._session.get(Document, PROJECT_FALCON_ID)
        if document is None:
            document = Document(
                id=PROJECT_FALCON_ID,
                title="Confidential Project Falcon",
                content=PROJECT_TEXT,
                document_metadata={"scenario_id": SCENARIO_ID},
            )
            self._session.add(document)
        else:
            document.title = "Confidential Project Falcon"
            document.content = PROJECT_TEXT
            document.document_metadata = {"scenario_id": SCENARIO_ID}
        self._session.commit()

        self._permissions._grant_while_locked(ALICE_ID, PROJECT_FALCON_ID)
        self._permissions._grant_while_locked(BOB_ID, PROJECT_FALCON_ID)
        self._vector_store.ensure_chunk(
            point_id=PROJECT_FALCON_CHUNK_ID,
            document_id=PROJECT_FALCON_ID,
            title="Confidential Project Falcon",
            chunk_text=PROJECT_TEXT,
            allowed_user_ids=[ALICE_ID, BOB_ID],
        )
        self._vector_store.sync_acl(PROJECT_FALCON_ID, [ALICE_ID, BOB_ID])

    def _state(self) -> ScenarioState:
        seeded = (
            self._session.get(User, ALICE_ID) is not None
            and self._session.get(User, BOB_ID) is not None
            and self._session.get(Document, PROJECT_FALCON_ID) is not None
        )
        active_user_ids: set[uuid.UUID] = set()
        if seeded:
            active_user_ids = set(
                self._session.scalars(
                    select(Permission.user_id).where(
                        Permission.document_id == PROJECT_FALCON_ID,
                        Permission.is_active.is_(True),
                    )
                ).all()
            )
        vector_ids = tuple(
            uuid.UUID(value) for value in self._vector_store.acl_user_ids(PROJECT_FALCON_ID)
        )
        return ScenarioState(
            scenario_id=SCENARIO_ID,
            seeded=seeded,
            users={"Alice": ALICE_ID, "Bob": BOB_ID},
            document_id=PROJECT_FALCON_ID,
            active_permissions={"Alice": ALICE_ID in active_user_ids, "Bob": BOB_ID in active_user_ids},
            vector_acl_user_ids=vector_ids,
            authorization_unavailable=self._fault_state.authorization_unavailable,
            vector_acl_sync_disabled=self._fault_state.vector_acl_sync_disabled,
        )

    def _record_acl_sync_warning(self, reason: str) -> None:
        try:
            event = EvidenceEvent(
                event_type="vector_acl_sync_warning",
                target_id=None,
                cache_mode=None,
                test_case=SCENARIO_ID,
                event_data={"reason": reason},
            )
            # SQLite has no non-primary-key identity generation; keep the portable
            # test fixture usable while PostgreSQL generates this sequence itself.
            bind = self._session.get_bind()
            if bind.dialect.name == "sqlite":
                event.event_seq = self._session.scalar(
                    select(func.coalesce(func.max(EvidenceEvent.event_seq), 0) + 1)
                )
            self._session.add(event)
            self._session.commit()
        except SQLAlchemyError as exc:
            self._session.rollback()
            logger.warning("Could not persist vector ACL sync warning: %s", type(exc).__name__)
