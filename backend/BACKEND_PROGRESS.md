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

Run-lock coverage: `PermissionManager.grant` and `PermissionManager.revoke` use the shared operation guard, and FastAPI maps `OperationConflict` to HTTP 409. No battery runner, mutating scenario/fault/reset API, or cache-changing manual query exists yet, so those paths do not acquire the lock today. When those operations are implemented, batteries must hold `RunLock.battery()` and each mutation/cache-changing query must use `RunLock.operation()`.

## Not started (wait for explicit request)
Step 3 onward: scenario lifecycle and target registry, oracle/evidence behavior, experiment runner, metrics and remaining API completion.
