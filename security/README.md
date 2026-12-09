# RevokRAG: security & retrieval layer

Section 6 of the API & Integration Contract: local Qdrant, embeddings, the
answer cache, and Targets A/B/C behind the shared `TargetAdapter` interface.
The backend (FastAPI, PostgreSQL, runner, oracle) is a teammate's workstream;
this package plugs into `backend/app/targets/`.

## Run

```bash
pip install -r requirements.txt
pytest                                   # 48 tests, about 0.5 s, no network or server
python scripts/demo_matrix.py            # prints the acceptance matrix from live runs
```

`REVOKRAG_EMBEDDER=auto|fastembed|hash` (default `auto`: FastEmbed
`BAAI/bge-small-en`, falls back to the deterministic hashing embedder if the
model can't load). Qdrant runs embedded in memory by default; set
`QDRANT_URL=http://localhost:6333` with `docker-compose.qdrant.yml` for a server.

## Layout

| File | What it does |
|---|---|
| `types.py` | `QueryRequest`, `TargetQueryResult`, `TargetAdapter`, `FaultState`, denial codes |
| `embeddings.py` | FastEmbed wrapper + `HashingEmbedder` fallback |
| `vector_store.py` | Qdrant collection `revokrag_chunks`, copied ACL, text-fetch log |
| `cache.py` | `AnswerCache`: none / exact / semantic / revalidating lookup |
| `permissions.py` | `PermissionService` protocol + `InMemoryPermissionStub` (stands in for PostgreSQL) |
| `targets/` | `base.py` shared pipeline, `target_a/b/c.py`, `registry.py` |
| `generator.py` | Deterministic template answers (no hosted LLM) |
| `exposure.py` | Reference L1/L2/L3 evaluation (the backend oracle owns the verdict) |
| `environment.py` | Wires the shared dependencies; `reset()` restores the canonical state |
| `fixtures.py` | Alice, Bob, Project Falcon, canary, test queries |

Qdrant payload per chunk: `chunk_id` (`project-falcon#0`), `document_id`,
`chunk_index`, `text`, `acl_users`.

## Targets

- **A, stale ACL:** filters on `acl_users` copied into Qdrant. On authz outage it falls back to the copied ACL and records `authz_fallback`.
- **B, pre-filter:** gets the allowed doc IDs from the authority, then searches only those. Fails closed.
- **C, post-filter:** runs an ID-only search (`with_payload=["chunk_id","document_id"]`), checks each doc against the authority, then fetches text for approved chunks only. Fails closed. Tests check `text_fetch_log` to show Alice's denied text was never fetched.

## Cache semantics

The cache is keyed by (target, user). On a cache hit, `retrieved_doc_ids` and
`context_doc_ids` are empty because nothing was retrieved for that query, and
the leak is visible at L3 only. `revalidating` re-checks every
`source_doc_id` against the authority. If any doc was revoked, the target
denies the request, evicts the entry and returns `cache_hit=true, denied=true`.
If the authority is down, it denies.

## Integration notes for the backend owner

1. **`trace` field (proposed addition).** `TargetQueryResult.trace` is a redacted list of
   events (`cache_hit`, `cache_evicted`, `authz_fallback`, `authorization_decision`,
   `context_assembled`, ...). It defaults to `[]`, so the frozen shape still validates,
   and it gives the EvidenceLogger the decision source and eviction details that the
   timeline needs. Needs agreement because it changes the contract.
2. **PermissionService.** Implement `is_allowed(user, doc)` and `allowed_document_ids(user)` over
   PostgreSQL and pass the service into `SecurityEnvironment(permissions=...)`. Outages are
   simulated by the targets from `set_faults`, so the real service doesn't need to fake them.
3. **ACL sync.** After a grant or revoke with `acl_sync_enabled`, call
   `vector_store.set_copied_acl(doc_id, users)`. With sync off, don't call it.
4. **Reset.** `SecurityEnvironment.reset()` re-indexes, re-copies the ACL, clears caches and target faults.
