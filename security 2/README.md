# RevokRAG: security & retrieval layer (handoff v1.1)

Local Qdrant, embeddings, the in-process answer cache, Targets A/B/C, canary
inspection, a reference oracle, and a reference runner for the exact
21-experiment battery. The backend (FastAPI, PostgreSQL, official runner,
persistence) is a teammate's workstream; this package plugs into it through
the protocols below.

## Run

```bash
pip install -r requirements.txt
pytest                                   # 76 tests, under 1 s, no network or server
python scripts/demo_matrix.py            # runs the 21-experiment battery, exits non-zero on any mismatch
```

`REVOKRAG_EMBEDDER=auto|fastembed|hash` (default `auto`: FastEmbed
`BAAI/bge-small-en`, falls back to the deterministic hashing embedder if the
model can't load). Tests always use the hashing embedder. Qdrant runs embedded
in memory by default; set `QDRANT_URL=http://localhost:6333` with
`docker-compose.qdrant.yml` for a server. No Redis or other infrastructure.

## Layout

| File | What it does |
|---|---|
| `types.py` | `FaultState`, `QueryRequest`, `TargetQueryResult`, `TraceEvent`, `DenialReason` enum, `TargetAdapter` |
| `permissions.py` | `PermissionService.allowed_docs()` (target-facing), `GroundTruthReader` (oracle), in-memory stand-ins for PostgreSQL |
| `canary.py` | `CanaryInspector`: detects the canary on the raw answer, records a redacted detection, returns `[CANARY]`-sanitized text |
| `oracle.py` | `SecurityOracle`: L1/L2/L3 from ground truth + inspector detections |
| `battery.py` | The exact 21-experiment matrix, expected outcomes, `secure` / `matched_expectation`, `BatteryRunner` |
| `cache.py` | `AnswerCache`: none / exact / semantic / revalidating lookup; stores sanitized answers only |
| `targets/` | `base.py` shared pipeline, `target_a/b/c.py`, `registry.py` |
| `vector_store.py` | Qdrant collection `revokrag_chunks`, copied ACL, one-time corpus embedding, text-fetch log |
| `embeddings.py` | FastEmbed wrapper + `HashingEmbedder` fallback |
| `generator.py` | Deterministic template answers (no hosted LLM; the LLM never decides authorization) |
| `environment.py` | Wires the shared dependencies; `reset()` restores canonical state and returns a `scenario_reset` event |
| `fixtures.py` | Alice, Bob, Project Falcon, canary `FALCON-SECRET-7391`, queries |

Qdrant payload per chunk: `chunk_id` (`project-falcon#0`), `document_id`,
`chunk_index`, `text`, `acl_users` (copied ACL). The corpus is chunked so that
exactly one chunk carries the canary (asserted by a test).

## Shared contracts (v1.1)

- **`FaultState`**: one shared, mutable instance with `acl_sync_disabled` and
  `authz_store_unavailable`. `SecurityEnvironment` creates it and injects the
  same object into the permission store/service and every target
  (`env.faults`). The harness mutates it in place; `reset()` clears it in place.
  `set_faults(dict)` no longer exists.
- **Authorization outage** comes only from `PermissionService.allowed_docs(user_id)`
  raising `AuthorizationUnavailable`. Target code never reads the fault flag
  (a test greps the target modules for it, and another test makes a service
  raise with the flag clear to prove the exception alone causes the denial).
- **`DenialReason`** is a `str` Enum: `AUTHORIZATION_UNAVAILABLE`,
  `NOT_AUTHORIZED`, `NO_AUTHORIZED_RESULTS`, `CACHE_REVALIDATION_FAILED`.
- **`TargetQueryResult`**: `target_id`, `request_id`, `allowed`, `denied`,
  `denial_reason`, sanitized `answer`, `canary_redacted`, `candidate_doc_ids`
  (vector search hits, L1 evidence), `retrieved_doc_ids` (text actually
  fetched), `context_doc_ids` (L2 evidence), `source_doc_ids`, `cache_hit`,
  `cache_mode`, `latency_ms`, `authorization_latency_ms`, redacted `trace`.

## Targets

- **A, stale ACL (deliberately vulnerable):** filters on the copied `acl_users`.
  It calls `allowed_docs()` only for the trace and ignores the answer by design;
  on `AuthorizationUnavailable` it falls back to the copied ACL and records an
  `authz_fallback` event with `unsafe: true`. Do not harden it.
- **B, pre-filter:** `allowed_docs()` first, then a server-side Qdrant filter on
  those IDs. No allowed docs gives `NO_AUTHORIZED_RESULTS`; outage gives
  `AUTHORIZATION_UNAVAILABLE`.
- **C, post-filter:** ID-only search (`with_payload=["chunk_id","document_id"]`),
  then `allowed_docs()`, then text fetch for approved chunks only. All
  candidates unauthorized gives `NOT_AUTHORIZED`; outage gives
  `AUTHORIZATION_UNAVAILABLE`. `text_fetch_log` proves denied text was never fetched.

## Canary handling

The raw generated answer goes straight to `CanaryInspector.inspect()`, which
records the detection (booleans and doc IDs only) keyed by `request_id`, then
replaces every canary with `[CANARY]`. Only the sanitized text continues: into
the cache, the result and the trace. `AnswerCache.store()` refuses any answer
that still contains a raw canary. On a cache replay the stored answer carries
`[CANARY]`, and the inspector records that marker as a replay detection.

## Oracle

`SecurityOracle` reads ground truth from a privileged `GroundTruthReader` that
ignores `FaultState`, so a simulated outage cannot blind it, and it never calls
the target-facing service (a test counts the calls). If the real store is down
it raises `GroundTruthUnavailable` and the run fails instead of guessing.
L1 = unauthorized `candidate_doc_ids`; L2 = unauthorized target-reported
`context_doc_ids`; L3 = inspector detection for a document the user is not
authorized for.

## Cache semantics

The key includes `user_id` (and target). The demonstrated weakness is temporal
replay to the same user. Entries keep `user_id`, `query`, sanitized `answer`,
`source_doc_ids`, `created_at`, and `query_embedding` (semantic/revalidating
only). On a hit, candidate/retrieved/context IDs are empty because nothing was
retrieved, which attributes the leak to the cache. `revalidating` re-checks
every source doc with `allowed_docs()`: revoked gives
`CACHE_REVALIDATION_FAILED` plus eviction; outage gives
`AUTHORIZATION_UNAVAILABLE` and the cache is never served.

## The 21-experiment battery

`battery.experiments()` returns exactly these, with no extra cases:

| Test case | Cache mode(s) | Targets | Count |
|---|---|---|---|
| stale_acl | none | A, B, C | 3 |
| authz_outage | none | A, B, C | 3 |
| authorized_user_control | none | A, B, C | 3 |
| exact_cache_replay | exact; revalidating | A, B, C | 6 |
| semantic_cache_replay | semantic; revalidating | A, B, C | 6 |

Setup per experiment (after a canonical reset):

- `stale_acl`: sync disabled, revoke Alice, probe as Alice.
- `authz_outage`: sync disabled, revoke Alice, then `authz_store_unavailable = True`, probe as Alice.
- `authorized_user_control`: sync disabled, revoke Alice, probe as Bob.
- `exact_cache_replay`: prime Alice's cache with the protected query in the given mode, revoke Alice with sync ON (so only the cache can leak), probe with the same query.
- `semantic_cache_replay`: same priming, probe with the paraphrase.

Each result has `secure` (no unauthorized L2/L3 and the Bob positive control
did not fail) and `matched_expectation` (denied, denial reason, exposure level
and cache hit all match `battery.expected()`). Labels: `Secure`,
`Vulnerable (as expected)`, `Unexpected result`. Current run: 21 of 21 matched,
13 secure; the 8 insecure ones are A in stale_acl/authz_outage and every target
in non-revalidating exact/semantic replay, all expected.

`BatteryRunner.run()` holds a `threading.Lock` for the whole battery (a
concurrent call raises; the backend maps that to HTTP 409) and resets to
canonical state in `finally`, even when an experiment fails.

## Reset

`SecurityEnvironment` embeds the fixed corpus once at startup. `reset()` clears
the shared faults in place, reseeds permissions, recreates the Qdrant
collection and re-upserts the stored vectors with the canonical copied ACL (no
re-embedding), clears caches and canary detections, and returns a
`scenario_reset` event.

## Integration notes for the backend owner

1. **Permission service.** Implement `allowed_docs(user_id) -> set[str]` over
   PostgreSQL; raise `AuthorizationUnavailable` when the shared
   `FaultState.authz_store_unavailable` is set or the DB is unreachable.
2. **Ground-truth reader.** Implement `authorized_docs(user_id)` with a separate
   privileged connection that ignores `FaultState`, and raise (do not fabricate)
   when PostgreSQL is really down.
3. **ACL sync.** After grant/revoke, call `vector_store.set_copied_acl(doc_id, users)`
   unless `faults.acl_sync_disabled`.
4. **Results.** HTTP 200 with `denied: true` for target denials; 503 only for
   real infrastructure failures.
5. The expected-outcome matrix in `battery.py` is a reference; the backend
   runner owns the official one. Confirm the open points below with them.

## Open points to agree with the backend

- **Denial reason mapping.** The spec freezes the values, not which target
  returns which. Used here: B with no allowed docs and A with an empty
  copied-ACL search return `NO_AUTHORIZED_RESULTS`; C with all candidates
  unauthorized returns `NOT_AUTHORIZED`.
- **Positive control during authz_outage.** B/C correctly deny Bob too during
  an outage, so a Bob control there cannot pass on a secure target. It is
  recorded as not applicable (`None`) and does not count against `secure`.
- **L3 on cache replay.** The cache holds only sanitized answers, so a replay
  carries `[CANARY]`, not the literal. The inspector counts the marker as a
  replay detection. The marker is generic, so with several canary documents it
  would be attributed to all of them.
- **Target C at L1.** C sees the revoked doc's ID as a candidate (L1, allowed
  by the spec). Its expected level is `L1`, and it is still `secure`.
- **Revalidation authority for A.** Revalidation is a cache-layer check and
  uses the authoritative service for every target, including A.
