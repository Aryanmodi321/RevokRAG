# RevokRAG Backend — Step 1 (foundation)

FastAPI + synchronous SQLAlchemy 2.0 + PostgreSQL 16. Only `/health` exists so far.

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

`.env` is git-ignored. Do not commit real credentials.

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
