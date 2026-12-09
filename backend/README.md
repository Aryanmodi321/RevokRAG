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
