# RevokRAG Backend

FastAPI + synchronous SQLAlchemy 2.0 + PostgreSQL 16. The API currently exposes the
deterministic A/B/C revocation workbench, the optional Acme HTTP target and the
post-revocation probe audit. See the root README for running the full stack with the frontend.

## Setup

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env               # then edit POSTGRES_PASSWORD
docker compose up -d postgres      # check: docker compose ps (should be healthy)
uvicorn app.main:app --reload --port 8000
```

Check it: `curl -i localhost:8000/health` (200 when PostgreSQL is reachable, 503 otherwise).
API docs: http://localhost:8000/docs

## Environment variables

| Variable | Default | Notes |
|---|---|---|
| `POSTGRES_PASSWORD` | none (required) | App refuses to start without it; Compose also requires it |
| `POSTGRES_HOST` / `POSTGRES_PORT` | `localhost` / `5432` | |
| `POSTGRES_DB` / `POSTGRES_USER` | `revokrag` / `revokrag` | |
| `DB_CONNECT_TIMEOUT_S` | `3` | Keeps `/health` fast when the DB is down |
| `LOG_LEVEL` | `INFO` | |
| `APP_ENV` | `development` | |
| `REVOKRAG_READER_TOKEN` | none | Required for reader access to `/api/v1/*` endpoints. |
| `REVOKRAG_OPERATOR_TOKEN` | none | Required for state-changing operations and experiment execution. |
| `ORACLE_POSTGRES_USER` / `ORACLE_POSTGRES_PASSWORD` | none | Optional separate read-only login for the independent oracle (see below). |
| `REVOKRAG_MAX_RUN_SECONDS` | `900` | Wall-clock cap for one probe audit. |

`.env` is git-ignored. Do not commit real credentials.

### Local API authentication

The API uses bearer tokens configured through `REVOKRAG_READER_TOKEN` and
`REVOKRAG_OPERATOR_TOKEN`. Use two separate, randomly generated values in your local
`backend/.env` or shell environment; do not reuse database credentials. Operators may
also read data. Readers may inspect targets, scenarios, runs, results, evidence, and
metrics. Reset/prepare, permission and fault mutations, manual queries, and starting a
run require the operator token. Both secrets must be non-empty and distinct. With valid
configuration, missing or invalid credentials receive HTTP 401; a reader trying an
operator operation receives HTTP 403. If either secret is missing, empty, or the two
secrets match, protected API routes fail closed with HTTP 503. Tokens are never returned
by the API.

For a local PowerShell session, generate and set independent values without placing
them in source files:

```powershell
$env:REVOKRAG_READER_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:REVOKRAG_OPERATOR_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Send them as `Authorization: Bearer <token>`. `/health`, `/docs`, `/redoc`, and
`/openapi.json` are intentionally public. Swagger UI pages are public, but each
`/api/v1` request made through them still requires the appropriate bearer token.

### Separate login for the oracle (recommended)

The independent oracle reads ground truth (`permissions`, `documents`) through its
own engine. By default it shares the application login, and `/health` reports
`"oracle_login": "shared"`. To give it a login that can only `SELECT` those two
tables, run once after `alembic upgrade head`:

```bash
psql -h 127.0.0.1 -U postgres -d revokrag -v oracle_password="'<random>'" -f scripts/create_oracle_role.sql
```

then set `ORACLE_POSTGRES_USER=revokrag_oracle` and `ORACLE_POSTGRES_PASSWORD=<random>`
in `backend/.env` and restart. `/health` then reports `"oracle_login": "separate"`.
`tests/test_oracle_role.py` checks that this role can read ground truth and cannot write.

### API surface

- Targets: `GET /api/v1/targets`, target detail, health, profile, and capabilities.
- Scenarios: list/state plus operator seed, prepare, and reset operations.
- Suites: the frozen A/B/C 21-case baseline and the post-revocation probe audit
  (`POST /api/v1/probe-audits`) for A, B, C and the registered Acme profile.
- Probe audits record an expected verdict for known deployments (all six Acme profiles;
  A/B/C with no cache or a revalidating cache), so `matched_expectation` is set. Pass
  `"expected"` to override. Other combinations stay unset rather than guessed.
- Runs: start and inspect baseline runs, results, sanitized evidence, comparison, and
  dashboard metrics derived from persisted rows.

### Additions for the frontend

- `GET /api/v1/session` returns the role of the supplied token (`reader` or `operator`), never the token.
- `GET /api/v1/acme/profiles` lists the six Acme profiles, their settings, and which one is registered.
- Probe-audit responses now include `profile`, `mode`, a safe subset of `configuration`,
  `created_at`/`started_at`/`finished_at`, `max_run_seconds`, and `progress` while a run is active
  (`phase`, probe count, `revoked_at`). Progress is in-memory in the backend process and holds
  only phase names, counters and timestamps.
- `REVOKRAG_MAX_RUN_SECONDS` (default 900) caps one probe audit. Requests whose windows cannot fit
  are rejected with 422. When the cap is reached, no further probes are sent, cleanup still runs,
  a warning is added, and a would-be `secure` verdict becomes `inconclusive`.
- `openapi.json` is generated from the app (see the root README) and feeds `frontend/src/types/api.gen.ts`.

## Auditing every Acme profile through the API

With the backend running and the realtarget virtual environment installed:

```bash
REVOKRAG_OPERATOR_TOKEN=<operator token> python scripts/run_api_profile_sweep.py --out ../api-profile-sweep
```

It launches each of the six Acme profiles in turn, waits until the backend reports it
healthy, runs a probe audit through `POST /api/v1/probe-audits`, and writes the API
responses plus `SUMMARY.md`.

## Tests

```bash
pytest -q                                   # no database needed
TEST_DATABASE_URL="postgresql+psycopg://USER:PASS@localhost:5432/revokrag" pytest -q -rs   # adds the real-PostgreSQL test
```

## Logging

Logs contain event names and exception *types* only. Never log DB URLs, passwords, request or response bodies.

## Shared result contract (B1)

The A/B/C API keeps its existing top-level query fields and run-result envelope while
adding a typed `contract` object. `contract.verdict` uses `secure`, `security_failure`,
`inconclusive`, `unsupported`, or `infrastructure_failure`; `matched_expectation` remains
a separate nullable field. `contract.exposure_level` is `none`, `L1`, `L2`, `L3`, or
`null` when the evidence cannot support a level. A missing trace identifier is `null`
with `unavailable` provenance. Diagnosis, capability coverage, and leak timeline fields
remain `null` until measured or provided by an authorized component.

| Existing field | Canonical field | Compatibility behavior |
|---|---|---|
| `assessment_status` | `contract.verdict` | Existing field remains in query and persisted result data. |
| `exposure` (`L1`/`L2`/`L3` findings) | `contract.exposure_level` | Findings remain available; the new field reports the highest supported level or `null`. |
| `secure` | None | Retained as a deprecated legacy outcome field; it is not used as the verdict or expectation field. |
| `matched_expectation` | `contract.matched_expectation` | Remains separate and is retained in its existing location. |
| `authorization_unavailable` | `authz_store_unavailable` | Old request name is accepted; responses expose both names from the same shared state. |
| `vector_acl_sync_disabled` | `acl_sync_disabled` | Old request name is accepted; responses expose both names from the same shared state. |
| `{ "detail": "..." }` errors | `{ "detail": "...", "code": "..." }` | Known safe 404/503 details remain; conflicts use one fixed safe detail. Infrastructure failures also identify the `infrastructure_failure` verdict. Validation errors use a fixed detail and never echo invalid input values. |

`GET /api/v1/query` adds `contract` while preserving its existing response fields.
Run-result endpoints preserve `result_data` and add a typed `contract` sibling. No
per-experiment timestamps, diagnosis, capability coverage, or leak-duration values are
invented; unavailable fields are explicitly `null`.
