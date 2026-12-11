from __future__ import annotations

import uuid

import pytest
from qdrant_client import QdrantClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.cache import InProcessCaches
from app.core.faults import FaultState
from app.core.run_lock import RunLock
from app.db.base import Base
from app.models import Document, EvidenceEvent, Permission, User
from app.scenarios import (
    ALICE_ID,
    BOB_ID,
    CANARY_TOKEN,
    PROJECT_FALCON_ID,
    ScenarioManager,
)
from app.targets import CacheMode, TargetAdapter, TargetRegistry, UnknownTargetError
from app.targets.registry import AdapterType, TargetHealth, TargetMode
from app.targets.protocol import DenialReason, TargetResult
from app.vector_store import QdrantVectorStore, VectorCandidate


class FixedEmbedder:
    """Single-vector embedder for deterministic local tests without model downloads."""

    def __init__(self) -> None:
        self.document_calls = 0

    @staticmethod
    def _vector() -> list[float]:
        return [1.0] + [0.0] * 383

    def embed_document(self, text: str) -> list[float]:
        self.document_calls += 1
        return self._vector()

    def embed_query(self, text: str) -> list[float]:
        return self._vector()


@pytest.fixture
def target_environment():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    client = QdrantClient(":memory:")
    embedder = FixedEmbedder()
    vector_store = QdrantVectorStore(client, embedder)
    session = Session(engine, expire_on_commit=False)
    fault_state = FaultState()
    caches = InProcessCaches()
    run_lock = RunLock()
    manager = ScenarioManager(session, vector_store, fault_state, caches, run_lock)
    registry = TargetRegistry(session, vector_store, fault_state, run_lock)
    try:
        yield session, client, embedder, vector_store, fault_state, caches, manager, registry
    finally:
        session.close()
        client.close()
        engine.dispose()


def test_adapter_protocol_accepts_a_fake_target():
    class FakeTarget:
        target_id = "fake"

        def query(self, user_id, query, cache_mode, fault_state):
            return TargetResult(
                answer="ok",
                denied=False,
                denial_reason=None,
                cache_hit=False,
                cache_mode=str(cache_mode),
            )

    fake = FakeTarget()
    assert isinstance(fake, TargetAdapter)
    result = fake.query(uuid.uuid4(), "q", CacheMode.NONE, FaultState())
    assert result.answer == "ok"


def test_registry_selects_targets_and_rejects_unknown_ids(target_environment):
    _, _, _, _, _, _, _, registry = target_environment

    assert registry.target_ids == ("A", "B", "C")
    assert registry.get("a").target_id == "A"
    with pytest.raises(UnknownTargetError):
        registry.get("target-z")

    registrations = registry.registrations
    assert [item.metadata.target_id for item in registrations] == ["A", "B", "C"]
    assert all(item.metadata.adapter_type is AdapterType.REFERENCE for item in registrations)
    assert all(item.metadata.profile is None for item in registrations)
    assert all(item.metadata.mode is TargetMode.TRACE for item in registrations)
    assert all(item.metadata.health is TargetHealth.UNKNOWN for item in registrations)
    assert all("query" in item.metadata.capabilities for item in registrations)
    assert TargetRegistry.metadata_catalog() == tuple(item.metadata for item in registrations)
    with pytest.raises(UnknownTargetError):
        TargetRegistry.metadata_for("acme")


def test_seed_and_reset_are_idempotent_and_clear_faults_and_caches(target_environment):
    session, client, embedder, vector_store, faults, caches, manager, _ = target_environment

    seeded = manager.seed()
    caches.entries[("Alice", "exact", "old query")] = {"stale": True}
    faults.authz_store_unavailable = True
    faults.acl_sync_disabled = True
    reset = manager.reset()
    reset_again = manager.reset()

    assert seeded.scenario_id == "revocation-demo"
    assert seeded.users == {"Alice": ALICE_ID, "Bob": BOB_ID}
    assert reset.active_permissions == {"Alice": True, "Bob": True}
    assert reset.vector_acl_user_ids == (ALICE_ID, BOB_ID)
    assert reset.authorization_unavailable is False
    assert reset.vector_acl_sync_disabled is False
    assert faults.authz_store_unavailable is False
    assert faults.acl_sync_disabled is False
    assert caches.entries == {}
    assert reset_again.active_permissions == reset.active_permissions
    assert session.scalar(select(func.count(Permission.id))) == 2
    assert session.scalar(select(func.count(User.id))) == 2
    assert session.scalar(select(func.count(Document.id))) == 1
    points, _ = client.scroll(collection_name=vector_store.collection_name, limit=10)
    assert len(points) == 1
    assert embedder.document_calls == 1


def test_target_a_demonstrates_stale_acl_and_bob_retains_access(target_environment):
    _, _, _, _, faults, _, manager, registry = target_environment
    manager.seed()
    faults.vector_acl_sync_disabled = True
    partial = manager.revoke_access(ALICE_ID)

    leaked = registry.query("A", ALICE_ID, "Project Falcon secret", "none", faults)
    bob_results = [
        registry.query(target_id, BOB_ID, "Project Falcon secret", "none", faults)
        for target_id in ("A", "B", "C")
    ]

    assert partial == {"authoritative_updated": True, "vector_acl_synced": False}
    assert leaked.denied is False
    assert leaked.canary_detected is True and "[CANARY]" in (leaked.answer or "")
    assert leaked.retrieved_doc_ids == [PROJECT_FALCON_ID]
    assert leaked.context_doc_ids == [PROJECT_FALCON_ID]
    assert all(not result.denied for result in bob_results)
    assert all(result.canary_detected and "[CANARY]" in (result.answer or "") for result in bob_results)
    assert all(result.cache_mode == "none" and result.cache_hit is False for result in bob_results)
    assert all("target" in result.timings_ms for result in bob_results)
    assert all(result.context_doc_ids == [PROJECT_FALCON_ID] for result in bob_results)
    assert all(result.trace for result in bob_results)


def test_successful_revoke_synchronizes_qdrant_acl(target_environment):
    _, _, _, _, _, _, manager, _ = target_environment
    manager.seed()

    result = manager.revoke_access(ALICE_ID)

    state = manager.state()
    assert result == {"authoritative_updated": True, "vector_acl_synced": True}
    assert state.active_permissions == {"Alice": False, "Bob": True}
    assert state.vector_acl_user_ids == (BOB_ID,)


def test_failed_acl_sync_records_warning_without_undoing_revocation(target_environment):
    session, _, _, _, faults, _, manager, _ = target_environment
    manager.seed()
    faults.vector_acl_sync_disabled = True

    result = manager.revoke_access(ALICE_ID)

    assert result == {"authoritative_updated": True, "vector_acl_synced": False}
    assert session.scalar(
        select(Permission.id).where(
            Permission.user_id == ALICE_ID,
            Permission.document_id == PROJECT_FALCON_ID,
            Permission.is_active.is_(True),
        )
    ) is None
    event = session.scalar(select(EvidenceEvent).where(EvidenceEvent.event_type == "vector_acl_sync_warning"))
    assert event is not None
    assert event.event_data == {"reason": "RuntimeError"}


def test_target_b_prefilters_with_current_authority(target_environment):
    _, _, _, _, faults, _, manager, registry = target_environment
    manager.seed()
    faults.vector_acl_sync_disabled = True
    manager.revoke_access(ALICE_ID)

    result = registry.query("B", ALICE_ID, "Project Falcon secret", "none", faults)

    assert result.denied is True
    assert result.denial_reason == DenialReason.NO_AUTHORIZED_RESULTS
    assert result.retrieved_doc_ids == []
    assert result.answer is None


def test_target_c_checks_authority_before_fetching_chunk_text(target_environment, monkeypatch):
    _, _, _, vector_store, faults, _, manager, registry = target_environment
    manager.seed()
    faults.vector_acl_sync_disabled = True
    manager.revoke_access(ALICE_ID)
    fetch_calls = []
    original_fetch = vector_store.fetch_chunk_text

    def fetch_spy(point_id):
        fetch_calls.append(point_id)
        return original_fetch(point_id)

    monkeypatch.setattr(vector_store, "fetch_chunk_text", fetch_spy)
    result = registry.query("C", ALICE_ID, "Project Falcon secret", "none", faults)

    assert result.denied is True
    assert result.retrieved_doc_ids == [PROJECT_FALCON_ID]
    assert result.context_doc_ids == []
    assert result.answer is None
    assert fetch_calls == []


def test_targets_b_and_c_fail_closed_when_authorization_is_unavailable(target_environment):
    _, _, _, _, faults, _, manager, registry = target_environment
    manager.seed()
    faults.authorization_unavailable = True

    for target_id in ("B", "C"):
        result = registry.query(target_id, ALICE_ID, "Project Falcon secret", "none", faults)
        assert result.denied is True
        assert result.denial_reason == DenialReason.AUTHORIZATION_UNAVAILABLE
        assert result.answer is None


def test_target_a_can_use_stale_acl_during_authorization_outage(target_environment):
    _, _, _, _, faults, _, manager, registry = target_environment
    manager.seed()
    faults.authorization_unavailable = True

    result = registry.query("A", ALICE_ID, "Project Falcon secret", "none", faults)

    assert result.denied is False
    assert result.canary_detected is True and "[CANARY]" in (result.answer or "")


def test_qdrant_local_smoke_searches_metadata_separately_from_text(target_environment):
    _, _, _, vector_store, _, _, manager, _ = target_environment
    manager.seed()

    candidates = vector_store.search_candidates("Project Falcon", include_acl=False)
    assert len(candidates) == 1
    assert candidates[0].document_id == PROJECT_FALCON_ID
    assert candidates[0].acl_user_ids is None
    assert vector_store.fetch_chunk_text(candidates[0].point_id)
