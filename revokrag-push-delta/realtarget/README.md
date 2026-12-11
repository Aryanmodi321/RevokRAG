# Acme knowledge assistant (real-pipeline audit target)

A small RAG service on a standard stack, kept fully separate from
`revokrag_security` (a test greps it for imports):

| Layer | What it uses |
|---|---|
| API | FastAPI, asserted identity accepted only with the trusted shim's admin bearer token |
| Chunking + vector store | LangChain `RecursiveCharacterTextSplitter`, `langchain_chroma.Chroma`, persistent Chroma (cosine) |
| Embeddings | real `all-MiniLM-L6-v2` (Chroma's ONNX build, downloaded once, about 80 MB) |
| Permissions | its own SQLite `documents` and `shares` tables |
| Generation | extractive (top sentences of the retrieved context) unless `ACME_LLM_URL` points at an OpenAI-compatible endpoint (Ollama, vLLM). The LLM path is untested here. |

Deployment knobs (env) that mirror common real configurations:

| Env | Meaning |
|---|---|
| `ACME_ACL_MODE=metadata` | ACL copied into chunk metadata at ingestion, refreshed by a periodic reindex job every `ACME_ACL_REINDEX_SECONDS` |
| `ACME_ACL_MODE=live` (default) | shares read from SQLite per request, then a server-side Chroma filter on the allowed doc ids |
| `ACME_CACHE_MODE=none/exact/semantic` | question-level response cache keyed per user, TTL `ACME_CACHE_TTL_SECONDS`, semantic threshold `ACME_SEMANTIC_THRESHOLD` (0.80) |
| `ACME_CACHE_REVALIDATE=1` | re-check every cached source doc against SQLite before serving a hit |
| `ACME_DEBUG_TRACES=1` | expose `/debug/retrieval/{request_id}` (admin only) |
| `ACME_AUTHZ_OUTAGE_FALLBACK=deny` (default) / `last_known` | when the permission tables cannot be read: answer HTTP 503 (fail closed), or serve from the last permission set read for that user (a "stale-if-error" resilience pattern) |
| `ACME_ENABLE_FAULTS=1` | expose `POST /admin/faults {"permissions_db_down": bool}` (test deployments only; it takes the permission READ path down, admin writes still land) |
| `ACME_DATA_DIR` | Persistent SQLite and Chroma data; isolated by the launcher per profile |
| `ACME_MODEL_CACHE_DIR` | Optional pinned MiniLM model cache path; defaults inside `ACME_DATA_DIR`, can be shared across isolated test profiles |
| `SHIM_DATA_DIR` | Durable scenario ownership ledger; isolated by the launcher per profile |
| `ACME_PROFILE` | Active launcher profile, checked by the backend before query execution |

`shim/server.py` is the RevokRAG adapter shim. It runs as its own process and
calls the app's HTTP API. Its authenticated, read-only audit call reads only
requested document IDs from Acme's own SQLite `shares` and `documents` tables;
it remains independent of the simulated query authorization outage. The SQLite
file is never exposed, and Acme permissions are never copied into backend
PostgreSQL.

`X-Acme-User` is an asserted identity, not authentication. `/ask` requires
`ACME_ADMIN_TOKEN`; only the shim holds that credential and supplies the
identity header. Both launcher processes bind to loopback by default. This is
a local demo boundary, not production authentication or a claim that loopback
deployment is secure against a compromised host or local process.

## One command

```bash
pip install -r requirements.txt
python launch.py --profile live-acl          # app on 127.0.0.1:8801, shim on 127.0.0.1:8802
```

Profiles: `stale-index`, `exact-cache`, `semantic-cache`, `live-acl`,
`live-acl-revalidating-cache`, `live-acl-last-known-fallback`. `--traces`
exposes debug traces, `--no-faults` hides the outage hook. Tokens are generated
per launch (or taken from `ACME_ADMIN_TOKEN` / `SHIM_TOKEN`) and never printed;
the shim URL and token go to `.acme-shim.env` (0600 on POSIX; Windows removes
inherited file ACLs and grants access only to the launching account). The backend
registers one backend target ID, `acme`, from `REVOKRAG_ACME_ENV_FILE` (or the
default `realtarget/.acme-shim.env`). The active profile and its ACL/cache
settings are checked against the backend selection before queries.

The shim maps Acme's HTTP 503 during a permission outage to a normal denial
(`denied: true`, `AUTHORIZATION_UNAVAILABLE`), and exposes the outage as the
`authz_outage` fault when the app has faults enabled.

ACL sync health is visible in `/healthz` and the authenticated shim health
response. It distinguishes disabled sync from failed sync and reports only
timestamps, status, and a failure count. Errors are logged by type only.
Scenario ownership is persisted in the shim's SQLite ledger, so cleanup can
recover after a shim restart. Reset is idempotent, deletes only shim-owned
documents, and fails if deletion, cache flush, or an enabled fault reset is
not acknowledged.

## Run by hand

```bash
pip install -r requirements.txt
ACME_ADMIN_TOKEN=dev-admin ACME_PROFILE=stale-index ACME_ACL_MODE=metadata ACME_DATA_DIR=./data/manual/acme uvicorn acme_rag.app:app --host 127.0.0.1 --port 8801
ACME_URL=http://127.0.0.1:8801 ACME_ADMIN_TOKEN=dev-admin SHIM_TOKEN=dev-shim uvicorn shim.server:app --port 8802
```

The audit runner in `security/scripts/run_real_audit.py` starts both for
each profile by itself.
