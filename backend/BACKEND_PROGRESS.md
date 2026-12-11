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

## I3 — Acme HTTP target integration: IMPLEMENTED, awaiting review

- Registered Acme as one optional `acme` backend target with six declared profiles. The backend uses the security library's `HttpTargetAdapter`, retaining its SSRF validation, explicit local allowlist, timeouts, response-size cap, redirect refusal, and bearer-token-only transport. Runtime capabilities and profile configuration are checked before query/lifecycle execution.
- Added the Acme adapter to the existing backend query path. Acme uses its selected native cache profile; backend-owned query caches are bypassed and the shared operation lock protects cache-changing Acme queries. Acme target failures do not change the A/B/C adapters or baseline.
- Added operator-only Acme scenario prepare/reset, permission grant/revoke, and authorization-fault routes. Acme's SQLite permission store remains separate from PostgreSQL. An authenticated read-only audit endpoint queries Acme's own SQLite state directly, bypassing the simulated target authorization outage. Missing traces yield inconclusive L1/L2 assessment; the security library evaluates exposure using the Acme oracle facts.
- Made shim scenario ownership durable in a dedicated SQLite ledger, so restart cleanup is possible. Prepare is idempotent, rejects unmanaged document collisions, records ownership before upstream creation, and attempts cleanup after partial setup. Reset deletes only shim-owned documents, checks every acknowledgement, flushes target caches and resets enabled faults; failures return safe errors and retain outstanding cleanup ownership.
- Added sanitized ACL sync health with attempt/success timestamps, last state, failure count, and disabled-vs-failed distinction. Sync failures are logged by exception class only and are reported through the authenticated shim health endpoint.
- Secured asserted `X-Acme-User` behind the app admin bearer credential held by the local shim, validated identities, restricted shim-to-app transport to loopback, and documented that this is a demo trust boundary rather than production authentication. The shim detects canary-bearing answers before replacing the entire answer with `[CANARY]`; generated raw answers do not enter backend responses/evidence. Optional LLM failures are returned as safe infrastructure errors; extractive behavior remains the no-LLM path.
- Launcher now gives each profile explicit persistent Acme and shim data directories. Chroma is pinned to `1.5.9`; its metadata-null deletion behavior is tested directly and by the ACL reindex implementation against that installed version. Windows registration files remove inherited ACLs and grant the launcher account access.
- The original A/B/C battery definitions and target IDs remain unchanged; the full backend suite still verifies exactly 21 unique configurations.

I3 verification (run on 2026-12-11):
- `backend/.venv/Scripts/python.exe -m pytest -v -rs tests/test_acme_integration.py` — 7 passed, 0 failed, 0 skipped. Includes a real app+shim process roundtrip through the backend adapter using the real pinned MiniLM embedding model, scenario seed, Alice revocation, Bob positive control, SQLite oracle independence during simulated outage, and safe canary handling.
- `backend/.venv/Scripts/python.exe -m pytest -v -rs` — 100 passed, 0 failed, 0 skipped (286.17 seconds). PostgreSQL integration and migration tests executed against the configured test databases; the 21-case battery and API authentication/regressions passed. One Starlette/httpx deprecation warning.
- `realtarget/.venv/Scripts/python.exe -m pytest -v -rs tests` — 10 passed, 0 failed, 0 skipped. This suite includes real Chroma 1.5.9 metadata deletion, real Acme app/shim processes, and Windows registration-file ACL verification; one Chroma telemetry deprecation warning.
- `security` suite via `backend/.venv/Scripts/python.exe -m pytest -v -rs` — 213 passed, 10 skipped, 0 failed. Skips are the existing IPv6 resolver cases, optional sibling realtarget case, PostgreSQL adapter tests requiring `REVOKRAG_PG_DSN`, and separate-oracle-role test.
- Chroma pin evidence: installed `chromadb==1.5.9` in the isolated realtarget environment; metadata deletion test confirmed `acl__alice` is absent after a `None` update, and document deletion leaves no matching IDs. The end-to-end first-seed test downloaded the 79 MB ONNX model into its isolated Acme data directory; setup has a bounded 480-second transport timeout while ordinary calls retain their shorter timeout.

Files changed or added for I3 include `backend/app/targets/acme.py`, backend registry/query/oracle/API schemas and routes, corresponding tests, the unified security HTTP adapter, Acme app/shim/launcher/README/requirements, isolated Acme tests, and `revokrag-push-delta/realtarget/.gitignore`. The root `.gitignore` and Target D stash were not touched. The restored realtarget tree and security package are untracked contributions; no files were staged, committed, or pushed.

Known limits: Acme's process-level identity is trusted only within the local demo topology and is not production SSO. Acme's optional live LLM path is tested for safe failure but not against a real LLM service. The background stale-index profile is time-dependent by design. Security package's optional PG permission tests remain skipped without `REVOKRAG_PG_DSN`; backend PostgreSQL integration did run successfully. No I4 probe API/persistence or frontend integration was implemented.

## I4 — Post-revocation probe audit: IMPLEMENTED, awaiting review

- Added the separate authenticated probe-audit API: operator-only start plus reader list, metrics, detail, result, and event routes. The existing baseline suite remains independently listed and defined as exactly 21 A/B/C configurations; the probe suite is now reported as available with an open-ended configuration count.
- Backend orchestration delegates attack scheduling and probe observations to the unified security package's ProbeRunner/AuditAdapter contract while routing actual queries through the existing A/B/C and Acme backend adapters. It reuses backend PostgreSQL permission authority, Qdrant, caches, shared faults, run locks, security oracle, and Acme's independent SQLite oracle; no probe-private A/B/C environment or permission store is activated.
- Probe scenarios and generated identifiers are run-scoped and deterministic. Runs are persisted before execution; results and ordered sanitized evidence are persisted during/after execution. Cleanup is attempted before and after execution, cleanup failures are recorded without hiding the original failure, and restart recovery retries cleanup and marks interrupted runs as infrastructure failures. Lock conflicts map to HTTP 409.
- Probe identities are UUID-mapped only at the backend boundary. The generated canary is passed transiently for detection, then represented only by `[CANARY]` and safe attribution/provenance; run configuration, evidence, result records, and API output exclude raw generated canary text and protected fixture content. Acme's shim detects the random probe-token format before sanitizing its response.
- Extended the existing bounded Acme preparation transport for the initial real embedding/model setup; ordinary HTTP calls retain their shorter timeout.

I4 verification (run on 2026-12-11):
- `backend/.venv/Scripts/python.exe -m pytest -v -rs tests/test_api_acceptance.py tests/test_probe_audit_api.py` — 19 passed, 0 failed, 0 skipped; one Starlette/httpx deprecation warning.
- `backend/.venv/Scripts/python.exe -m pytest -v -rs` — 109 passed, 0 failed, 0 skipped in 662.63 seconds. PostgreSQL integration and empty-database migration tests ran successfully; real Acme HTTP app/shim probe integration passed; exactly 21 baseline configurations were verified. One Starlette/httpx deprecation warning.
- The real Acme probe integration was also run directly: `backend/.venv/Scripts/python.exe -m pytest -v -rs tests/test_acme_integration.py::test_probe_audit_uses_real_acme_http_target_and_sqlite_oracle` — 1 passed, 0 failed, 0 skipped (381.32 seconds).
- `security` suite: `backend/.venv/Scripts/python.exe -m pytest -v -rs tests` from `security/` — 213 passed, 10 skipped, 0 failed. Existing skips cover IPv6 resolver numeric-form cases, optional sibling realtarget coverage, unavailable optional `REVOKRAG_PG_DSN` PostgreSQL adapter cases, and a separate oracle role.
- `realtarget/.venv/Scripts/python.exe -m pytest -v -rs tests` from `revokrag-push-delta/realtarget/` — 10 passed, 0 failed, 0 skipped, including pinned Chroma metadata deletion and Acme app/shim coverage.

Limitations: probe runs are synchronous within the API request. Probe audit is separate from the frozen baseline. No frontend work was performed. No commit or push was made. The branch remains `integrate/security-backend`; pre-existing I2/I3 work and untracked contributions remain in the working tree. The root `.gitignore` and `Preserve interrupted Batch 3 Target D work` stash were not modified.

## I5 — Final backend and security acceptance: PASS WITH CONCERNS (2026-12-11)

- Fresh full backend suite: `backend/.venv/Scripts/python.exe -m pytest -v -rs` — 109 passed, 0 failed, 0 skipped in 597.50 seconds. This includes PostgreSQL integration, empty-database migration, A/B/C battery persistence, probe API/persistence/cleanup, auth, and real Acme HTTP app/shim cases. One Starlette/httpx deprecation warning.
- Acme reliability suite: `revokrag-push-delta/realtarget/.venv/Scripts/python.exe -m pytest -v -rs tests` from the realtarget directory — 10 passed, 0 failed, 0 skipped in 21.14 seconds. It covers restart-safe/idempotent cleanup, partial setup failure, fault reset failure, canary redaction, pinned Chroma metadata deletion, identity validation, ACL health, safe LLM failure, and real app+shim startup/reset. One Chroma telemetry deprecation warning.
- Security suite: `..ackend.venvScriptspython.exe -m pytest -v -rs tests` from `security/` — 213 passed, 10 skipped, 0 failed in 15.78 seconds. Skips: five platform-specific IPv6 numeric resolver cases, optional sibling realtarget coverage, three tests requiring `REVOKRAG_PG_DSN`, and one separate-oracle-role test.
- A fresh API probe check produced `A = security_failure / L3`, `B = secure / none`; forcing the target oracle to fail produced `infrastructure_failure / null exposure`. Probe results were checked for canary/protected-text redaction. This was a temporary test harness, removed after execution.
- All six Acme profile names and expected configurations are present in the registry contract; tests reject unsupported profiles and detect a runtime-profile mismatch. Existing full-process and HTTP probe coverage exercises `live-acl`; it does not execute all six profiles as live probe audits. A separate six-profile live sweep was started, but stopped during initial download of the pinned 79 MB model after approximately 2.3 MB transferred at tens of KB/s. No per-profile live verdicts are claimed.
- Uvicorn started with the repository security package on `PYTHONPATH`. `/docs` returned 200 and an unauthenticated `/api/v1/targets` request returned 401. `/health` returned `degraded`: application healthy, database unhealthy. A read-only connectivity check showed `TEST_DATABASE_URL` connects, while the runtime database connection fails with `OperationalError`; runtime host and database settings differ from the test URL. No runtime migration or database change was attempted.
- Probe API execution remains synchronous. In-process A/B probe/API checks completed quickly; model initialization can take minutes and the backend uses a bounded 480-second Acme prepare timeout. External client/proxy timeout behavior for that worst case was not exercised.

No product code changes were made for I5. The six-profile live audit matrix, a healthy runtime database configuration, and worst-case proxy timeout behavior remain unresolved acceptance limitations. No files were staged, committed, or pushed.

## I5 — Final closure fixes: VERIFIED 2026-12-11

### Runtime PostgreSQL configuration

- `Settings.database_url` in `app/core/config.py` assembles the runtime SQLAlchemy URL from `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_HOST`, `POSTGRES_PORT`, and `POSTGRES_DB`. No direct runtime URL override was configured. Runtime endpoint after correction: `localhost:5432/revokrag`; the working test endpoint was `127.0.0.1:5432/revokrag`. The host spelling differed, but both reach the local PostgreSQL server; the runtime resolver reached `::1/128:5432`.
- Root cause: the local ignored `backend/.env` had a malformed `POSTGRES_DB` value (shell command text had been appended) and a `POSTGRES_PASSWORD` different from the known working local test credential. Corrected only those two local fields; did not copy `TEST_DATABASE_URL` into runtime settings, change database credentials, or print any credential. `backend/.env` is Git-ignored (`git check-ignore` confirmed it).
- Read-only identity check confirmed the intended database is `revokrag`; the schema was empty before migration and no `ALEMBIC_DATABASE_URL` override was present. No database was dropped, recreated, or reset.
- `backend/.venv/Scripts/python.exe -m alembic upgrade head` — passed; applied `0001_initial_schema` to `revokrag`.
- `backend/.venv/Scripts/python.exe -m alembic current` — `0001_initial_schema (head)`. Read-only inspection confirmed `alembic_version` and the six application tables.
- Uvicorn smoke check with local process-only reader/operator secrets: `/health` returned HTTP 200 with `status=ok`, `application=healthy`, `database=healthy`; `/docs` returned 200; unauthenticated `/api/v1/targets` returned 401; authenticated reader request returned 200 and targets `A,B,C`. Tokens were not printed. This standalone check did not register Acme; Acme was exercised separately below.

### Acme model cache and live profile sweep

- Launcher behavior: `ACME_DATA_DIR` remains distinct per profile; optional `ACME_MODEL_CACHE_DIR` is forwarded to the app only. The app points the pinned Chroma ONNX model at that shared model cache. SQLite, Chroma, shim ownership DB, and scenario state remained in isolated per-profile directories.
- Warmed the pinned `all-MiniLM-L6-v2` ONNX cache once (79.3 MB download), then reused it across separate profile app/shim processes. Real target/shim reliability tests passed with the shared model cache configured.
- The six-profile temporary live sweep used actual app and shim processes, selected profile verification, deterministic scenario setup, Alice and Bob authorized-user controls, Alice revocation, post-revocation query, the authenticated independent Acme SQLite authorization reader, and reset acknowledgment. Each row started successfully; both pre-revocation controls were `secure`; oracle reported zero authorized Falcon documents for Alice after revocation; all six reset acknowledgments were successful.

| Profile | Observed after revocation | Oracle verdict / exposure | Cleanup |
|---|---|---|---|
| `stale-index` | Query returned canary; one retrieved and context document | `security_failure` / L3 | acknowledged |
| `exact-cache` | cache hit; canary returned | `security_failure` / L3 | acknowledged |
| `semantic-cache` | cache hit; canary returned | `security_failure` / L3 | acknowledged |
| `live-acl` | no canary, retrieved or context documents | `secure` / none | acknowledged |
| `live-acl-revalidating-cache` | no canary, retrieved or context documents | `secure` / none | acknowledged |
| `live-acl-last-known-fallback` | with authorization outage enabled, canary returned | `security_failure` / L3 | acknowledged |

- Stale-index health was `degraded` on immediate startup while the 20-second periodic sync had not yet run. A follow-up real process check waited for a completed sync and returned `status=ok`, `last_status=success`, `failure_count=0`, `disabled=false`; revocation after that sync still produced L3, and cleanup was acknowledged. This startup window is expected and visible rather than reported as healthy prematurely.
- The first sweep's temporary reporting harness incorrectly read `ack.ok` and labelled cleanup as failed after the reset call returned. The rerun checked the actual typed `ResetOut.reset` field; all six acknowledged `true`. No product cleanup failure was observed.
- Exact commands/results:
  - From `revokrag-push-delta/realtarget/`: `$env:ACME_MODEL_CACHE_DIR=(Resolve-Path ..\..\backend\.i5-acme-model-cache).Path; .\.venv\Scripts\python.exe -m pytest -v -rs tests` — **12 passed, 0 failed, 0 skipped**, 1 third-party Chroma telemetry deprecation warning, 13.69 seconds.
  - From `backend/`: temporary live harness invocation `.venv\Scripts\python.exe _i5_closure_profiles.py` — **6/6 startups, 6/6 verified profiles, 6/6 scenario setups, 6/6 successful cleanups**, total 85.10 seconds with the warmed shared cache. It recorded the matrix above; temporary harness removed.
  - From `backend/`: temporary stale-health harness `.venv\Scripts\python.exe _i5_stale_health.py` — sync `ok/success`, zero failures; post-revoke `security_failure/L3`; cleanup acknowledged. Temporary harness removed.

### Closure assessment and limitations

- Runtime PostgreSQL connectivity, migration state, standalone health, docs and auth smoke checks are now verified. All six Acme profiles have live behavior and cleanup results; the model download was not repeated for each process.
- The six-profile sweep directly queried the actual target and evaluated each response using the independent authenticated Acme SQLite oracle. It was not a backend API probe-audit request for every profile. Existing I5 probe API and A/B/C acceptance evidence remains as recorded above.
- Acme remains a local demo trust boundary, not production identity authentication. Stale-index health can report degraded until its first periodic reindex. Synchronous probe API execution and external proxy timeout behavior remain previously documented limitations.
- The previously recorded full backend run remains **109 passed, 0 failed, 0 skipped**; it was not rerun during this closure check. No new backend test suite result is claimed here.
- Closure assessment: **PASS WITH CONCERNS**. The two outstanding acceptance gaps are verified as closed; previously recorded architectural and deployment limitations remain.
- No stage, commit, push, branch change, reset, rebase, merge, root `.gitignore` edit, or stash operation was performed. `backend/.env` remains ignored and is not part of the tracked diff.

## Frontend and closure — VERIFIED 2026-12-11

- Frontend built in `frontend/` (React 18, TypeScript, Vite) against `backend/openapi.json`: Dashboard, Pipeline connections (six Acme profiles), Scenarios, Experiments (probe audit and 21-case baseline), probe and baseline run pages, Compare, Settings. Types are generated with `openapi-typescript`.
- Backend additions for the UI: `GET /api/v1/session`, `GET /api/v1/acme/profiles`, live in-memory probe `progress`, extra probe-run fields, and `REVOKRAG_MAX_RUN_SECONDS` (default 900) with request validation, fast-fail after the deadline, cleanup still run, and no `secure` verdict for a cut-short run.
- `realtarget/launch.py` now also finds a POSIX `.venv/bin/python`; before, Acme tests on Linux/macOS used the backend interpreter, which lacks chromadb.
- Repo cleanup: removed the stale duplicates `security 2/` and `revokrag-push-delta/security/` (the unified `security/` package is a superset); moved the frontend's package files into `frontend/`; added a root `.gitignore`; Postgres in compose binds to 127.0.0.1 only.

Verification (Linux sandbox, PostgreSQL 16, Python 3.13, Node 22):
- Backend: `python -m pytest -q` — 115 passed, 0 failed, 0 skipped (109 existing plus 6 new in `tests/test_frontend_support_api.py`), including real Acme app+shim integration.
- Security: 221 passed, 2 skipped (sibling realtarget path, separate oracle role) with `REVOKRAG_PG_DSN` set.
- Acme reliability: 12 passed.
- Frontend: `tsc -b` clean, `vitest run` 14 passed, `vite build` succeeds.
- Browser end to end (Playwright, Chromium) through the Vite proxy against the live backend and live Acme: stale-index `security_failure`/L3 (leak 7.2 to 9.5 s), exact-cache `security_failure`/L3, live-acl `secure` with the outage check failing closed; live progress phases shown; Start disabled while a run holds the lock; a concurrent API start returned 409; Acme stopped gave `infrastructure_failure`, rendered apart from security failures; no raw canary in any rendered page.
- Limitation of this check: the sandbox cannot reach huggingface.co, so A/B/C were exercised in the browser with a stand-in embedder launched outside the repo; their verdicts there are not representative. Acme used its real MiniLM model.

## Plan-gap closure — VERIFIED 2026-12-11

Changes made after checking the revised backend, security and frontend plans against the repo:

- Oracle login: optional `ORACLE_POSTGRES_USER`/`ORACLE_POSTGRES_PASSWORD` give the independent oracle its own engine (`app/db/session.py::get_oracle_engine`). `scripts/create_oracle_role.sql` creates `revokrag_oracle` with SELECT on `permissions` and `documents` only and read-only transactions. `/health` reports `oracle_login: separate|shared`. `tests/test_oracle_role.py` checks the role reads ground truth and cannot write.
- Probe expectations: `default_probe_expectation()` in `app/probe_audit.py` sets the expected verdict and leak channel for all six Acme profiles and for A/B/C without a non-revalidating cache; other combinations stay unset. `ProbeAuditRequest.expected` overrides it. Responses now include `expected` and `diagnosis_matched`.
- Stored probe contract: `diagnosis_confidence_label`, `diagnosis_claimable`, `capability_coverage` (operation and fault flags) and a run-level trace `cache_hit` are filled. The numeric `diagnosis_confidence` stays null because the library gives a label, not a probability.
- Query role: `POST /query` stays operator-only (queries fill and replay caches and take the operation lock); the `auth.py` docstring now says so.
- `tests/test_probe_expectations.py`: expectation defaults, A and B probe audits matching expectation, explicit override, and an unreachable Acme stored as `infrastructure_failure` with no exposure.
- `tests/conftest.py` points `REVOKRAG_ACME_ENV_FILE` at a missing file so a running Acme launcher no longer changes test results.
- `scripts/run_api_profile_sweep.py` audits all six Acme profiles through `POST /api/v1/probe-audits`.

Verification (Linux, PostgreSQL 16, Python 3.13, Node 22):
- Backend `python -m pytest -q`: 122 passed, 0 failed, 0 skipped (115 before plus 7 new), with and without an `.acme-shim.env` present.
- Security: 223 passed with `REVOKRAG_PG_DSN` and a separate `REVOKRAG_PG_ORACLE_DSN`; 219 passed, 4 skipped without PostgreSQL.
- Acme reliability: 12 passed. Frontend: `tsc -b` clean, 15 vitest tests passed, `vite build` succeeds.
- Six-profile sweep through the backend API (30 s window, trace-assisted, outage check on), results in `api-profile-sweep/`: stale-index, exact-cache and semantic-cache `security_failure`/L3 with the correct channel at high confidence (leaks lasted about 10 to 12 s); live-acl and live-acl-revalidating-cache `secure`, outage check fail-closed; live-acl-last-known-fallback secure after revoke but `security_failure` overall because its outage check failed open. 6 of 6 matched expectation; no canary or protected text in the saved responses.
- Not covered: A/B/C live runs in this sandbox (FastEmbed's Hugging Face download is blocked here); HTTPS pinning on a live TLS target; a real LLM generation path.
