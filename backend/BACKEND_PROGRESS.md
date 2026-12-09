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

## Not started (do not begin until requested)
Step 2 onward: models + Alembic, seed/reset/state, permissions, faults, adapter interface, oracle/evidence, runner, metrics, tests
