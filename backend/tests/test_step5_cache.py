from datetime import datetime, timezone
import uuid

from app.cache import CacheEntry, InProcessCaches


def _entry(user_id, *, target_id="A", strategy="exact", query="falcon", embedding=None):
    document_id = uuid.uuid4()
    return CacheEntry(
        user_id=user_id,
        target_id=target_id,
        strategy=strategy,
        normalized_query=query,
        answer="safe answer",
        retrieved_doc_ids=(document_id,),
        context_doc_ids=(document_id,),
        source_doc_ids=(document_id,),
        created_at=datetime.now(timezone.utc),
        embedding=embedding,
    )


def test_exact_cache_is_scoped_to_user_target_and_query():
    cache = InProcessCaches()
    alice, bob = uuid.uuid4(), uuid.uuid4()
    alice_entry = _entry(alice)
    cache.put(alice_entry)

    assert cache.get_exact(alice, "a", " Falcon  ", "exact") == alice_entry
    assert cache.get_exact(bob, "A", "falcon", "exact") is None
    assert cache.get_exact(alice, "B", "falcon", "exact") is None
    assert cache.get_exact(alice, "A", "other", "exact") is None


def test_semantic_cache_is_scoped_and_uses_ninety_percent_threshold():
    cache = InProcessCaches()
    alice, bob = uuid.uuid4(), uuid.uuid4()
    cache.put(_entry(alice, strategy="semantic", embedding=(1.0, 0.0)))

    assert cache.get_semantic(alice, "A", (0.91, 0.4146), strategy="semantic") is not None
    assert cache.get_semantic(alice, "A", (0.89, 0.456), strategy="semantic") is None
    assert cache.get_semantic(bob, "A", (1.0, 0.0), strategy="semantic") is None
