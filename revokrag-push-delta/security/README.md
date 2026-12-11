# RevokRAG: security & retrieval layer (handoff v1.1)

Local Qdrant, embeddings, the in-process answer cache, Targets A/B/C, canary
inspection, a reference oracle, and a reference runner for the exact
21-experiment battery. The backend (FastAPI, PostgreSQL, official runner,
persistence) is a teammate's workstream; this package plugs into it through
the protocols below.

## Run

```bash
pip install -r requirements.txt
pytest                                   # 212 tests (+4 PostgreSQL tests when REVOKRAG_PG_DSN is set), about 2 s
python scripts/demo_matrix.py            # runs the 21-experiment battery, exits non-zero on any mismatch
python scripts/validate_diagnosis.py --out ../probe-validation   # seeded-fault validation, about 10 min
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


---

# Probe audit, packaged for the backend (v1.2)

Everything below is additive. The 21-experiment battery, its expectations and
the 124 tests that existed before are unchanged (the battery still matches 21
of 21, 13 secure). The probe audit is a separate suite and never adds
experiments to the battery.

## The runner interface (S2)

```python
from revokrag_security.probe import ProbeRunner, RunRequest, default_registry, register_acme

registry = default_registry()                      # targets A, B, C with seeded fault profiles
register_acme(registry, env_file="../realtarget/.acme-shim.env")   # optional: Acme behind its shim
result = ProbeRunner(registry).run(RunRequest(target_id="target-a", profile="stale-acl-lag",
                                              mode="black-box", window_s=30))
store(result.to_json())                            # deterministic JSON, schema "revokrag-probe-run/1"
```

| Piece | File | What it does |
|---|---|---|
| `RunRequest`, `RunResult` | `probe/contract.py` | The shared contract: run id, experiment id, target id, profile, scenario id, timestamps, `verdict` (revocation), `overall_verdict` (worst of revocation and every check that ran), `secure`, `exposure_level`, `matched_expectation`, leak timeline, diagnosis (class, cause, confidence, evidence rules), checks, capability coverage, warnings, sanitized per-probe timeline |
| `ProbeTargetRegistry` | `probe/registry.py` | target id + profile -> adapter. `register_reference_targets`, `register_http_target`, `register_acme` |
| `ProbeRunner` | `probe/runner.py` | Holds a non-blocking lock (`RunInProgress` -> HTTP 409), never raises for a target failure (those become `infrastructure_failure`); raises `UnknownProbeTarget` only for a caller error |
| `AuditAdapter` | `adapters/base.py` | The protocol both adapters satisfy: health, capabilities, prepare, grant, revoke, query, trace, fault, reset |
| `InProcessProbeAdapter` | `adapters/inprocess.py` | Runs targets A, B, C in a private `SecurityEnvironment` with a seeded fault, behind the same response models, evidence and provenance as the HTTP adapter |

Every timeline value carries an origin: `auditor_derived` (canary detection),
`auditor_measured` (latency), `target_reported` (denial flag, trace fields) or
`unavailable` (not observed; never filled in). Reports keep only sanitized
answers and a sha256 prefix of the per-run random canary.

**Seeded profiles** for A, B, C (`probe/registry.py`): `none`, `stale-acl`
(copied ACL never synced), `stale-acl-lag` (synced 5 s after a change),
`exact-cache`, `semantic-cache` (TTL 6 s), `stale-acl-lag+exact-cache`,
`revalidating-cache`, `stale-acl-only-copy`. Reference targets add a fixed
150 ms delay to fresh generation by default, standing in for an LLM call; it is
disclosed in each result's `reported_config` and validation is also reported
with it set to 0.

## Diagnosis rules

Black-box evidence only: which query kinds leak (the exact primed wording vs
never-repeated paraphrases) and whether each leaking answer arrives at
cache-hit or fresh-retrieval latency, compared with a latency fingerprint
taken before revocation (cold answer, repeats of the same question, first-time
unrelated questions).

| Observed after revocation | `channel_class` | Confidence |
|---|---|---|
| Only the exact primed wording leaks, at cache latency, while paraphrases asked at the same time are clean | `exact_cache` | high (medium without clean paraphrases in the leak span) |
| Never-seen paraphrases leak at cache latency | `semantic_cache` | medium; high with 3+ such leaks and a strong fingerprint |
| Leaks arrive at fresh-retrieval latency | `non_cache` (stale index or copied ACL is a labelled hypothesis) | medium with paraphrase leaks and 3+ slow leaks, else low (not claimable) |
| Some leaks at cache latency and others at retrieval latency | `mixed` | medium with 2+ of each, else low |
| Latency does not separate the two | `unknown` | low, not claimable |

A leak that stops inside the window adds the rule "consistent with a fixed
delay (cache TTL or sync/reindex interval)". In trace-assisted mode the
target-reported `cache_hit` flag decides instead (high confidence, but it is
the target's own claim). Black-box mode only ever claims L3.

## Authorization-outage check

When a target exposes the `authz_outage` fault, the runner adds a phase after
the main window: re-grant the victim and wait (bounded) until the victim sees
the canary again, take the authorization store down, revoke the victim, then
probe the victim and the still-authorized control (exact wording and fresh
paraphrases, so a cache in front cannot hide the retrieval path), then restore.

| Observed during the outage | Check verdict | `fail_mode` |
|---|---|---|
| Revoked victim gets the canary, main window was clean | security_failure, attributable to the outage | fail_open |
| Revoked victim gets the canary, but it also leaked without the fault | security_failure, not attributable | unknown |
| Only the control is served | inconclusive (does not fail closed; never reported as secure) | fail_open |
| Nobody served, preconditions met | secure within the observed window | fail_closed |
| Too many errors / victim never saw the canary after re-grant | infrastructure_failure / inconclusive | unknown |

Targets without the hook get `unsupported` for this check, which never changes
`overall_verdict`.

## Permission backends (S0)

`SecurityEnvironment(config, embedder, faults=<shared FaultState>,
permission_backend=<factory>)`. The factory gets the shared `FaultState` and
the vector store and returns a `PermissionBackend(admin, service,
ground_truth)`:

- `admin` (`PermissionAdmin` protocol): seed, grant, revoke, users_for; syncs
  the copied ACL unless `faults.acl_sync_disabled`.
- `service` (`PermissionService`): `allowed_docs()`; raises
  `AuthorizationUnavailable` on the simulated fault or any real store error.
- `ground_truth` (`GroundTruthReader`): the oracle's reader, its own
  connection, ignores `FaultState`, raises `GroundTruthUnavailable` instead of
  guessing.

`in_memory_backend` is the default. `permissions_sql.py` is a DB-API reference
implementation (`psycopg` with `paramstyle="format"`, or `sqlite3`) until the
backend's own PostgreSQL manager is plugged in; it only has to honour the same
three protocols. `tests/test_permission_backends.py` runs the full battery and
the contract tests on memory, SQLite and PostgreSQL:

```bash
REVOKRAG_PG_DSN="host=127.0.0.1 port=5432 user=revokrag_admin dbname=revokrag" \
REVOKRAG_PG_ORACLE_DSN="host=127.0.0.1 port=5432 user=revokrag_oracle dbname=revokrag" pytest
```

With a separate oracle role, a test also checks that role cannot write.

## Adapter SSRF additions (S3)

Blocked regardless of the Python version's `ipaddress` tables: IPv6 loopback,
unspecified, ULA, link-local, site-local, multicast, IPv4-mapped and
IPv4-compatible forms, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4
(`2002::/16`), Teredo (`2001::/32`) and AWS IMDS over IPv6. Scoped (zone id)
literals are rejected. Numeric IPv4 spellings (`2130706433`, `0x7f.1`,
`017700000001`, `127.1`) resolve to loopback and are blocked. IPv6 literals are
bracketed in the URL, Host header and dev allowlist (`[::1]:8900`). DNS
rebinding: each call resolves once and dials the vetted IP literal, so the
client cannot re-resolve; a later answer that turns private is blocked before
any request. Redirects (301, 302, 303, 307, 308) to private, metadata or IPv6
loopback addresses are refused without a second request.

## What can and cannot be claimed

- To our knowledge: black-box diagnosis of exact cache vs semantic cache vs
  non-cache path (for example a stale index) from answers and timing, while
  re-probing over time after a revocation, shown on our own pipelines only
  (reference targets A, B, C and the Acme pipeline we wrote).
- Not novel, do not claim: measuring revocation latency, cache replay as a
  leak, or black-box revocation audits in general. Detecting that a cache
  exists from timing is also prior art (for example
  [Gu et al., Auditing Prompt Caching in Language Model APIs, ICML 2025](https://arxiv.org/abs/2502.07776)
  and [The Early Bird Catches the Leak, 2024](https://arxiv.org/html/2409.20002)).
- Diagnosis needs a latency gap. When a fresh answer costs under 50 ms, the
  rules stop using latency and fall back to query-kind evidence; see
  `probe-validation/` for what that costs.
- An `unsupported` or `inconclusive` result is never reported as secure, and
  `secure` always means "within the observed window".
