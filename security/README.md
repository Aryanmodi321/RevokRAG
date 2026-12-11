# RevokRAG Security

One Python distribution and import root for the A/B/C security reference
implementation and the HTTP/black-box/probe extensions.

## Install and import

From the repository root, install the local package in editable mode with its
test extras:

```powershell
python -m pip install -e ".[test,fastembed]" --no-deps
```

Install declared dependencies separately from a reviewed lock/constraints file
before running outside the already provisioned development environment. The
package root is `security/`; the only Python import root is
`security/revokrag_security/`.

```python
from revokrag_security import SecurityEnvironment, BatteryRunner, FaultState
from revokrag_security.adapters import HttpTargetAdapter
from revokrag_security.blackbox import BlackBoxAudit
from revokrag_security.probe import ProbeRunner, RunRequest
```

Run local package tests from `security/`:

```powershell
python -m pytest -v -rs
```

## Ownership and shared contracts

`FaultState` is the single canonical typed package contract, with
`acl_sync_disabled` and `authz_store_unavailable`. A caller may inject the
same mutable fault object into `SecurityEnvironment`; values are never copied.
The adapter wire operation name `authz_outage` is a transport-level legacy
name and maps to `authz_store_unavailable` in the in-process adapter.

The core `SecurityEnvironment` uses in-memory permissions by default for
standalone tests. `permission_backend` is an injection point for an application
adapter. The bundled `permissions_sql.py` is a DB-API reference implementation
for isolated examples/tests only. It is not the backend's A/B/C permission
authority and must not be pointed at the application's permission tables.
The backend retains PostgreSQL permission and oracle ownership.

`InProcessProbeAdapter` creates an isolated deterministic environment only when
no environment is injected. Integrations can inject an environment factory;
the backend should use an adapter around its own services when their target
contract differs. The backend continues to own battery lifecycle, persistence,
API authentication, run locks, and metrics. The probe audit remains separate
from the frozen 21-case battery.

The core target pipeline sanitizes answers before returning them. It records
redacted canary detections in `CanaryInspector`; raw answer text must not be
persisted. The black-box probe detector uses a fresh per-run canary and emits
sanitized evidence.

Acme remains a separate application with its own SQLite authority. Register
its shim using `revokrag_security.probe.register_acme`; the backend's
PostgreSQL permissions do not control Acme. The Acme processes and profile are
configured separately through `realtarget/launch.py`.

## Included APIs

- A/B/C target implementations and the fixed 21-case reference battery.
- User/target-scoped exact, semantic and revalidating cache behavior.
- Canary inspection and independent ground-truth reader protocols.
- HTTP adapter, SSRF destination policy, response validation and provenance.
- Black-box revocation audit and probe result contracts/runner.

The API is currently versioned as a source package (`1.0.0`). Dependency
constraints are broad and must be locked by the consuming application before
deployment.
