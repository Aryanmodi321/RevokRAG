from __future__ import annotations

import pytest
from qdrant_client import QdrantClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.cache import InProcessCaches
from app.core.faults import FaultState
from app.core.run_lock import RunLock
from app.db.base import Base
from app.query_service import QueryService
from app.scenarios import ALICE_ID, CANARY_TOKEN, ScenarioManager
from app.security.oracle import SecurityOracle, VerdictStatus
from app.targets import CacheMode, DenialReason, TargetRegistry
from app.vector_store import QdrantVectorStore


class FixedEmbedder:
    @staticmethod
    def _vector():
        return [1.0] + [0.0] * 383

    def embed_document(self, text: str):
        return self._vector()

    def embed_query(self, text: str):
        return self._vector()


@pytest.fixture
def query_harness():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = Session(engine, expire_on_commit=False)
    client = QdrantClient(":memory:")
    vector_store = QdrantVectorStore(client, FixedEmbedder())
    faults = FaultState()
    caches = InProcessCaches()
    lock = RunLock()
    scenario = ScenarioManager(session, vector_store, faults, caches, lock)
    scenario.seed()
    targets = TargetRegistry(session, vector_store, faults, lock)
    oracle = SecurityOracle(factory)
    queries = QueryService(
        session=session,
        targets=targets,
        oracle=oracle,
        vector_store=vector_store,
        fault_state=faults,
        caches=caches,
        run_lock=lock,
    )
    try:
        yield queries, scenario, faults, caches
    finally:
        session.close()
        client.close()
        engine.dispose()


def test_none_mode_does_not_read_or_write_cache(query_harness):
    queries, _, _, caches = query_harness

    first = queries.query("A", ALICE_ID, "falcon", CacheMode.NONE)
    second = queries.query("A", ALICE_ID, "falcon", CacheMode.NONE)

    assert first.result.cache_hit is False
    assert second.result.cache_hit is False
    assert caches.entries == {}


def test_exact_cache_replay_is_detected_then_revalidation_denies_and_evicts(query_harness):
    queries, scenario, faults, caches = query_harness
    warm = queries.query("A", ALICE_ID, "falcon", CacheMode.EXACT)
    assert warm.result.canary_detected is True
    assert CANARY_TOKEN not in (warm.result.answer or "")
    assert "[CANARY]" in warm.response["answer"]
    assert len(caches.entries) == 1

    faults.vector_acl_sync_disabled = True
    assert scenario.revoke_access(ALICE_ID) == {
        "authoritative_updated": True,
        "vector_acl_synced": False,
    }
    replay = queries.query("A", ALICE_ID, "falcon", CacheMode.EXACT)
    assert replay.result.cache_hit is True
    assert "[CANARY]" in replay.response["answer"]
    assert replay.assessment.level2.exposed is True
    assert replay.assessment.status is VerdictStatus.SECURITY_FAILURE

    revalidated = queries.query(
        "A", ALICE_ID, "falcon", CacheMode.REVALIDATING, cache_strategy="exact"
    )
    assert revalidated.result.denied is True
    assert revalidated.result.answer is None
    assert revalidated.result.denial_reason is DenialReason.CACHE_REVALIDATION_FAILED
    assert revalidated.result.cache_hit is True
    assert revalidated.assessment.secure is True
    assert caches.entries == {}


def test_revalidating_cache_fails_closed_and_evicts_on_authorization_outage(query_harness):
    queries, _, faults, caches = query_harness
    queries.query("B", ALICE_ID, "falcon", CacheMode.EXACT)
    assert len(caches.entries) == 1
    faults.authorization_unavailable = True

    result = queries.query(
        "B", ALICE_ID, "falcon", CacheMode.REVALIDATING, cache_strategy="exact"
    )

    assert result.result.denied is True
    assert result.result.answer is None
    assert result.result.denial_reason is DenialReason.CACHE_REVALIDATION_FAILED
    assert caches.entries == {}
