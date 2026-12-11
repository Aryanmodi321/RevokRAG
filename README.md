# RevokRAG

RevokRAG audits a retrieval-augmented generation (RAG) pipeline for one question:
**after a user's access to a document is revoked, can that user still get the
document's content, for how long, and through which layer?**

It revokes a synthetic user's access, keeps probing with exact, paraphrased and
unrelated questions, and checks every answer for a per-run canary. It reports a
verdict, the exposure level (L1 retrieved, L2 in context, L3 in the answer), how
long the leak lasted, and a labelled hypothesis about the cause (stale index,
exact cache, semantic cache). An independent permission oracle decides what the
user was allowed to see; the target's own claims are never used as ground truth.

Scope of the claims: results hold for the pipelines in this repo (reference
targets A/B/C and the Acme pipeline the team built), the synthetic scenario, and
the probing window of each run. To our knowledge no existing open tool measures
post-revocation leak duration this way, but we have not surveyed every tool, and
RevokRAG has not been tested against third-party RAG products.

## What is in the repo

| Folder | What it is |
|---|---|
| `backend/` | FastAPI + PostgreSQL API: targets, scenarios, the 21-experiment A/B/C baseline, probe audits, results, evidence, metrics. `backend/openapi.json` is the API schema. |
| `security/` | `revokrag_security` package: reference targets, HTTP adapter with SSRF guard, black-box probe runner, verdict and diagnosis rules. |
| `revokrag-push-delta/realtarget/` | **Acme**: a LangChain + Chroma RAG app built by the team as an audit target, plus the RevokRAG shim and `launch.py`. Six deployment profiles. |
| `frontend/` | React + TypeScript + Vite audit console. |

## Run it locally

You need Python 3.11+, Node 20+, and PostgreSQL 16 (Docker is the easy way).
Commands are shown for PowerShell; bash equivalents are the same apart from
virtual-environment activation (`source .venv/bin/activate`).

### 1. Backend

```powershell
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt          # also installs ../security in editable mode
copy .env.example .env                   # then edit .env (see below)
docker compose up -d postgres            # PostgreSQL on 127.0.0.1:5432
python -m alembic upgrade head
uvicorn app.main:app --port 8000
```

In `backend/.env` set `POSTGRES_PASSWORD` and two different random tokens:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"   # run twice
```

`REVOKRAG_READER_TOKEN` can read everything; `REVOKRAG_OPERATOR_TOKEN` can also
start runs and change scenarios. Both live only in `.env` (git-ignored), so they
survive restarts. Optional: `REVOKRAG_MAX_RUN_SECONDS` (default 900) caps one
probe audit's wall-clock time; cleanup still runs when the cap is hit, and a run
cut short is never reported as secure.

Check: `curl http://localhost:8000/health` returns `{"status":"ok", ...}`.
The first A/B/C run downloads the FastEmbed `BAAI/bge-small-en` model from Hugging Face.

### 2. Acme target (optional, needed for the Acme demo)

```powershell
cd revokrag-push-delta\realtarget
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python launch.py --profile stale-index --traces
```

This starts Acme on 127.0.0.1:8801 and its shim on 127.0.0.1:8802, and writes
`.acme-shim.env` (URL and a fresh token) that the backend reads on the next
request; no backend restart is needed. The first audit downloads Chroma's
79 MB MiniLM model. Only one profile runs at a time; to audit another, stop it
(Ctrl-C) and relaunch with a different `--profile`:
`stale-index`, `exact-cache`, `semantic-cache`, `live-acl`,
`live-acl-revalidating-cache`, `live-acl-last-known-fallback`.

### 3. Frontend

```powershell
cd frontend
npm install
npm run dev                              # http://localhost:3000
```

The dev server proxies `/api` and `/health` to `http://127.0.0.1:8000`
(override with `REVOKRAG_BACKEND_URL`). Open **Settings**, paste the operator
token, then **Experiments → Start audit**.

The token is kept for the browser tab by default; choose "On this device" to
keep it across browser restarts. It is only ever sent in the `Authorization`
header and is never shown again.

## Demo walk-through

1. **Pipeline connections**: the six Acme profiles, which one is registered, and
   targets A/B/C with adapter type, mode and capabilities. "Test connection"
   checks health.
2. **Experiments**: pick Acme, keep trace-assisted mode, 30 s window, outage
   check on, and start. The run card shows the backend's live phase (prepare,
   prime, revoke and probe, outage check, clean up) and the probe count. Start
   stays disabled while any run holds the lock; a second start returns HTTP 409.
3. **Run page**: verdict badge (five states), exposure level, expectation
   (shown separately), leak curve with the revoke moment and when the leak
   stopped, diagnosis card (a hypothesis with confidence and supporting
   evidence), outage check, capability coverage and the evidence timeline with
   provenance labels and a cleanup confirmation. Export gives a sanitized JSON
   report.
4. **Compare**: put a leaking profile (stale index) next to a secure one
   (live ACL) on a shared time axis.

Results we observed in our own runs (25 s windows, trace-assisted, Dec 2026):
stale-index leaked in both runs, for about 1 to 4 s in one and 7 to 10 s in the
other (it depends on where the 20 s reindex falls after the revoke); exact-cache
leaked (L3); live-acl was secure and its outage check failed closed. Your numbers will differ; they are demo data, not guarantees.

## Tests

```powershell
# backend (needs PostgreSQL test databases; see backend/README.md)
cd backend; python -m pytest -q
# security package
cd security; python -m pytest -q
# Acme reliability tests
cd revokrag-push-delta\realtarget; python -m pytest -q tests
# frontend
cd frontend; npm test; npm run build
```

After changing the API, regenerate the schema and the frontend types:

```powershell
cd backend; python -c "import json; from app.main import app; open('openapi.json','w').write(json.dumps(app.openapi(), indent=2, sort_keys=True)+'\n')"
cd ..\frontend; npm run gen:types
```

## Safety

Run audits only against isolated, authorized test deployments with synthetic
data. `launch.py` exposes Acme's authorization-outage fault hook by default so
the outage check can run; pass `--no-faults` to hide it. The UI asks for
confirmation before starting an audit, because an audit revokes access and can
take the target's permission store down. Acme's asserted-identity header is a local demo trust boundary, not
production authentication. The UI never renders raw canary values or protected
text (answers show `[CANARY]`), treats all target text as untrusted, and asks for
confirmation before reset, revoke or fault injection.

## Known limits

- Probe audits run synchronously inside the API request, in a single backend
  process. Live progress is kept in that process's memory.
- One Acme profile runs at a time; switching means relaunching `launch.py`.
- Acme answers extractively by default; the optional LLM path is untested.
- Probe runs carry an expected verdict only where it is established (all Acme
  profiles; A/B/C with no cache or a revalidating cache). Elsewhere "matched
  expectation" shows as "not set".
- Diagnosis confidence is a label (high, medium, low), not a probability. With
  no latency gap between cache hits and fresh answers most leaks are diagnosed
  "unknown, low"; the validation cases are the ones the rules were tuned on.
- HTTPS IP pinning with SNI is unit-tested only; local runs use plain http on an
  allowlisted loopback port.
