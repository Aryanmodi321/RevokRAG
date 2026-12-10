# BACKEND_PROGRESS

Source of truth: `RevokRAG_Combined_Dev_and_Design_Spec` PDF (no BACKEND_SPEC.md existed at Step 1).

## Step 1 — FastAPI foundation: COMPLETE
- [x] FastAPI app factory, `/health` (unversioned, per contract)
- [x] Pydantic settings; DB password required, no default
- [x] Sync SQLAlchemy engine (lazy), `get_db` dependency, declarative `Base`
- [x] PostgreSQL via Docker Compose
- [x] Logging config (no secrets/bodies)
- [x] requirements.txt, .env.example, README

Verification: 3 tests pass against real PostgreSQL 16 (2 pass + 1 skipped when `TEST_DATABASE_URL` is unset);
live uvicorn run returned 200 (DB up), 503 (DB stopped), 200 (DB restarted); startup fails fast without POSTGRES_PASSWORD.
Not verified: `docker compose up` itself (no Docker in the build sandbox; PostgreSQL was a native install).

## Decisions
- `/health` returns 200 `{status: ok}` or 503 `{status: degraded}` with per-component status; exception text is never returned or logged.
- Driver: psycopg 3 (`postgresql+psycopg`). Connect timeout 3 s.
- Layout follows the contract (`app/api/v1/endpoints`, `core`, `db`); no empty future modules created.

## Step 2 — Models, migrations, permissions and run coordination: COMPLETE
- [x] UUID models and PostgreSQL JSONB metadata/results/evidence
- [x] Initial Alembic migration and active-permission partial unique index
- [x] Permission grant/revoke/check/allowed-document operations with retained history
- [x] Typed shared fault state and authorization-unavailable failures
- [x] Shared synchronous run lock; conflicts map to HTTP 409
- [x] Permission, fault, lock, migration and full-suite tests

Verification: full backend suite passed (14 passed, 2 skipped); the initial migration applied to a temporary PostgreSQL schema, its metadata matched the models, the partial unique index rejected a duplicate active grant, and the temporary schema was removed. The two normal-suite skips are the live-health check (`TEST_DATABASE_URL` unset) and the migration test (`TEST_MIGRATION_DATABASE_URL` unset); migration validation was run separately against PostgreSQL.

Outstanding configuration issue: `backend/.env` has a malformed `POSTGRES_DB` assignment containing appended command text, so settings resolve to a database name that does not exist. The process environment did not override this setting. `.env` was not changed. Safe correction: edit only the `POSTGRES_DB` value to `revokrag` (or remove that setting to use the default), keeping each setting on its own line.

Run-lock coverage: permission grant/revoke and scenario seed/reset/revoke use the shared operation guard; FastAPI maps conflicts to HTTP 409. The Phase 5 runner holds `RunLock.battery()` for the full battery. Only explicitly marked internal scenario/cache operations on the battery-owning thread may reuse that lock; external conflicts continue to raise `OperationConflict`.

## Step 3 — Scenario lifecycle and target registry: COMPLETE
- [x] Typed adapter contract and registry for targets A, B and C
- [x] Target A uses copied Qdrant ACLs; B prefilters using PostgreSQL; C checks PostgreSQL before fetching chunk text
- [x] Deterministic, idempotent `revocation-demo` seed/reset/state with Alice, Bob, Project Falcon and a fixed canary chunk
- [x] Partial ACL synchronization preserves PostgreSQL revocation, returns both status flags, and records a warning event when possible
- [x] Reset restores scenario permissions, vector ACLs, in-process caches and fault switches; existing chunk vectors are reused
- [x] Target, lifecycle, partial-sync, positive-control and local Qdrant smoke tests

Verification: full backend suite passed (25 passed, 2 skipped). Step 3 tests use local in-memory Qdrant with a fixed 384-dimensional test embedder; the FastEmbed model itself remains lazily loaded and its weights were not downloaded during tests. The two skips remain the live-health check (`TEST_DATABASE_URL` unset) and migration test (`TEST_MIGRATION_DATABASE_URL` unset); the migration was validated separately in Step 2.

## PostgreSQL test configuration
- [x] `tests/conftest.py` does not load `backend/.env` to obtain test URLs; it uses variables already present in the process.
- [x] No direct `python-dotenv` dependency is declared for test URL loading.
- [x] `backend/.env` remains Git-ignored and unchanged.
- [ ] Windows User-scope `TEST_DATABASE_URL` and `TEST_MIGRATION_DATABASE_URL` were retrieved into the PowerShell process and were non-empty, but both PostgreSQL connections failed password authentication.
- [ ] PostgreSQL regression and migration tests were not rerun with the Windows User-scope URLs because connections failed.

## Phase 3 PostgreSQL regression verification
- [x] Scenario seed/reset/state, permission history restoration and Qdrant ACL restoration
- [x] Target A stale ACL behavior; B pre-filter; C post-filter; Bob positive control
- [x] Partial PostgreSQL/Qdrant sync behavior and warning evidence

Verification: PostgreSQL regression plus migration checks passed (4 passed, 0 skipped).

## Phase 4 — Security oracle, exposure and sanitization: COMPLETE
- [x] Independent direct-SQL ground-truth reader using its own injected session factory
- [x] Separate L1 retrieval-ID, L2 target-reported context and L3 canary-answer findings
- [x] Separate `secure` and `matched_expectation` values
- [x] Central canary sanitization before API serialization, TestResult/EvidenceEvent persistence and logging
- [x] Denied results serialize with a null answer; authorization and persistence infrastructure failures fail closed
- [x] PostgreSQL tests cover outage independence, exposure levels, target classification, redaction and rollback

Previous verification using backend `.env` loading: Phase 4 PostgreSQL tests passed (8 passed, 0 skipped); full suite passed (39 passed, 0 skipped), with temporary schemas removed. This does not validate the current Windows User-scope URLs, which failed authentication.

Known limitations: FastEmbed model weights are lazy-loaded and were not downloaded during tests; Qdrant tests use deterministic 384-dimensional test embeddings. The existing malformed `POSTGRES_DB` setting remains unchanged; tests connect through the two explicit test URLs.

Current implementation phase: Phase 4 code is present and Phase 5 implementation is in progress but not PostgreSQL-validated; Phase 6 has not started. Latest validation is blocked because both Windows User-scope test URL variables are absent from the Codex test process; no commit was made and nothing was pushed.
Latest repository commit: `95b34f5` on `backend-dev`; current backend work remains uncommitted and not pushed.

## Combined Phase 4 + Phase 5 — INCOMPLETE (2026-12-09)
- Phase 4 implementation remains present: independent oracle, L1/L2/L3 findings, sanitization and safe result/evidence persistence.
- Phase 5 now has the fixed 21-configuration matrix, a synchronous experiment runner, user-scoped exact/semantic caches, cache revalidation through current PostgreSQL permissions, redacted result/evidence writes, and canonical scenario reset in `finally`.
- The runner uses the existing `TestRun`, `TestResult` and `EvidenceEvent` models. `scenario_reset` is recorded after a battery. Lock reuse is limited to explicitly marked same-thread internal battery work; ordinary permission mutations still conflict.
- Semantic cache similarity threshold is 0.90.
- Added local SQLite/Qdrant runner coverage as a supplemental functional check; this does not replace required PostgreSQL validation.

Verification on 2026-12-09:
- Focused command (from `backend/`, after setting `PYTHONPATH` to `.venv/Lib/site-packages`): `\.python-runtime\cpython-3.14.8-windows-x86_64-none\python.exe -m pytest -q tests/test_step5_runner.py tests/test_step5_experiment_matrix.py tests/test_step5_cache.py tests/test_step2_run_lock.py tests/test_step2_permissions.py` — 17 passed.
- Full command (same interpreter and environment): `\.python-runtime\cpython-3.14.8-windows-x86_64-none\python.exe -m pytest -q tests` — 32 passed, 1 failed, 10 errors, 1 skipped.
- The Windows User-scope `TEST_DATABASE_URL` and `TEST_MIGRATION_DATABASE_URL` variables were both absent from the test process. The migration test failed because `TEST_MIGRATION_DATABASE_URL` was unavailable; 10 Phase 3/4 PostgreSQL tests errored because `TEST_DATABASE_URL` was unavailable. The single skip was the database-dependent health check. No PostgreSQL connectivity or migration result is claimed.
- Phase 3 PostgreSQL regressions, Phase 4 PostgreSQL tests, Phase 5 PostgreSQL persistence/cache tests, and migration integration remain unverified. The combined milestone is incomplete; Phase 6 has not started.
- The test runs used a locally downloaded Python 3.14.8 runtime because the backend `.venv` launcher referenced a Python executable that returned Access Denied. The temporary runtime and uv cache were removed after testing.
- No commit or push was made. Root `.gitignore` remains untouched and unstaged.

## PostgreSQL environment recovery check — 2026-12-09
- Direct `Environment.GetEnvironmentVariable(..., 'User')` checks returned empty for both `TEST_DATABASE_URL` and `TEST_MIGRATION_DATABASE_URL`; assigning those values into the test process also left both absent.
- This confirms the variables are currently missing at Windows User scope, rather than merely failing to inherit into the Codex process. It cannot establish whether they were never configured or were later removed.
- PostgreSQL connection checks, migration tests, Phase 3/4/5 PostgreSQL tests, and another full-suite run were not attempted because the required URLs were missing. No credentials or database settings were changed.

## Batch 1 stabilization — VERIFIED 2026-12-10
This verification supersedes the 2026-12-09 missing-variable test status above. Both Windows User-scope URLs were present in the current test process; read-only checks connected as `revokrag` to `revokrag` and `revokrag_test_migrations`. No URL or credential was printed.

Implementation completed for Phases 4–5:
- Security assessments now distinguish `secure`, `security_failure`, `inconclusive`, and typed `infrastructure_failure`. Canary evidence without an authoritative document match remains inconclusive; it does not fabricate a verdict.
- Sanitized persistence includes the assessment status and L3 inconclusive flag. Canary-bearing transient answers are still redacted before result/evidence persistence and logging.
- QueryService records measured `query_total` latency for target and cache paths. `compare_run()` summarizes measured latency, cache, verdict and exposure results; missing latency remains `None` with zero samples rather than a fabricated zero latency.
- Step 5 PostgreSQL tests cover the 21-result battery, evidence attributes and sequence order, redaction, exact-cache replay/revalidation, authorization outage, and canonical reset after injected runner failure.
- The matrix remains exactly 21 cases. The local SQLite/Qdrant runner test is supplementary; PostgreSQL integration tests also passed.

Files created in Batch 1:
- `app/metrics.py`
- `tests/test_step5_metrics.py`
- `tests/test_step5_query_service.py`
- `tests/test_step5_postgres.py`

Files modified in Batch 1:
- `app/security/oracle.py`
- `app/security/evaluation.py`
- `app/query_service.py`
- `tests/test_step4_postgres.py`
- `BACKEND_PROGRESS.md`

Test commands run from `backend/`:
- `.venv\Scripts\python.exe -m pytest -v -rs tests/test_step3_scenarios_targets.py` — 11 passed.
- `.venv\Scripts\python.exe -m pytest -v -rs tests/test_step3_postgres_regression.py` — 3 passed.
- `.venv\Scripts\python.exe -m pytest -v -rs tests/test_step4_postgres.py` — 9 passed on final run.
- `.venv\Scripts\python.exe -m pytest -v -rs tests/test_step5_cache.py tests/test_step5_query_service.py tests/test_step5_experiment_matrix.py tests/test_step5_runner.py tests/test_step5_metrics.py` — 9 passed on final run.
- `.venv\Scripts\python.exe -m pytest -v -rs tests/test_step5_postgres.py` — 3 passed.
- `.venv\Scripts\python.exe -m pytest -v -rs tests/test_step2_migration.py` — 1 passed.
- `.venv\Scripts\python.exe -m pytest -v -rs` — 53 passed, 0 failed, 0 skipped (one third-party deprecation warning).
- `git diff --check` — passed.

PostgreSQL safety and cleanup:
- Migration and Phase 3–5 PostgreSQL fixtures create uniquely named disposable schemas, set their search path for test DDL, then drop only those schemas. No fixture drops or truncates the application database or `public` schema.
- After tests, read-only checks found zero leftover Step 3, Step 4, Step 5, or migration test schemas.
- Migration integration passed against the isolated schema in `revokrag_test_migrations`.

Resolved during validation: the first Step 4 run exposed an uninitialized inconclusive flag (7 failed, 2 passed); the flag was fixed and the rerun passed 9/9. The first Step 5 focused run had one incorrect test assertion about the canary being a substring of the full transient answer (1 failed, 8 passed); the assertion was corrected to verify containment, and the rerun passed 9/9.

Batch 1 status: Step 3 regressions pass; Phases 4 and 5 meet this batch's implementation and test criteria. Step 6 API routes and acceptance contract remain NOT STARTED. The backend still exposes only `GET /health`. No commit or push was made; all Batch 1 project edits are inside `backend/`, and the root `.gitignore` remains untouched.

## Batch 2 — Backend API and acceptance tests: VERIFIED 2026-12-10

- Added the versioned API for scenario state/list/seed/reset; permission grant/revoke/read; fault state/read/update; target list/details/query; the fixed battery definition and execution; run list/detail/results; ordered evidence; and run comparison. Existing `/health` remains available.
- API handlers use the existing PermissionManager, ScenarioManager, TargetRegistry, QueryService, ExperimentRunner, SecurityOracle and comparison/persistence logic. Request-scoped objects share the existing process-wide FaultState, cache container, and RunLock. Permission revocation now supports an arbitrary user/document pair while preserving PostgreSQL-first revocation and partial vector ACL synchronization reporting.
- Added validated Pydantic request and response schemas, safe infrastructure error responses, HTTP 409 lock conflicts, HTTP 200 target denials, measured-only comparison output, redaction on result/evidence responses, and CORS restricted to the configured frontend origin (`http://localhost:3000` by default).
- Added PostgreSQL-backed HTTP acceptance tests using unique disposable schemas and in-memory Qdrant. Coverage includes OpenAPI and CORS, scenario lifecycle, grant/revoke and partial sync, faults, target/query validation, redacted denial and vulnerable responses, 21-result execution, result/evidence retrieval and ordering, comparison, infrastructure failures, canonical reset after failed execution, and lock conflicts.

Validation run from `backend/` using `.venv\Scripts\python.exe` and the configured PostgreSQL test databases:
- `python -m pytest -v -rs tests/test_api_acceptance.py` — 8 passed, 0 failed, 0 skipped.
- `python -m pytest -v -rs tests/test_step3_scenarios_targets.py tests/test_step3_postgres_regression.py` — 14 passed, 0 failed, 0 skipped.
- `python -m pytest -v -rs tests/test_step4_postgres.py` — 9 passed, 0 failed, 0 skipped.
- `python -m pytest -v -rs tests/test_step5_cache.py tests/test_step5_query_service.py tests/test_step5_experiment_matrix.py tests/test_step5_runner.py tests/test_step5_metrics.py tests/test_step5_postgres.py` — 12 passed, 0 failed, 0 skipped.
- Final complete suite: `python -m pytest -v -rs` — 61 passed, 0 failed, 0 skipped. The empty-database migration test and PostgreSQL integration tests ran successfully; fixtures used disposable schemas and cleaned them up. One Starlette/httpx deprecation warning was emitted.
- `git diff --check` — passed.

Batch 2 status: implementation and PostgreSQL acceptance validation complete. Implementation commit: `f6556a91744c0adbfcfce64553f531333a0f0933` on `backend-dev`. The post-commit full suite passed (61 passed, 0 failed, 0 skipped; one Starlette/httpx deprecation warning). The commit was not pushed. The existing untracked root `.gitignore` remains unchanged and excluded. The shared API executes the battery synchronously in the request; asynchronous job status and distributed execution remain out of scope.
