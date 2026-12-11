import { useState } from "react";
import { useApi } from "../../hooks/useApi";
import { pipelineApi } from "../../services/pipeline";
import { ApiError } from "../../services/api";
import { Card } from "../../components/shared/Card";
import { ErrorPanel, Loading } from "../../components/shared/States";
import { useConfirm } from "../../components/shared/ConfirmDialog";
import { Icon } from "../../components/shared/Icon";

export function ScenariosPage() {
  const scenarios = useApi(pipelineApi.scenarios);
  const state = useApi(pipelineApi.scenarioState);
  const faults = useApi(pipelineApi.faults);
  const targets = useApi(pipelineApi.targets);
  const { confirm, dialog } = useConfirm();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const acmeRegistered = !!targets.data?.some((t) => t.target_id === "acme");
  const scenarioId = scenarios.data?.[0]?.scenario_id ?? "revocation-demo";

  const act = async (key: string, label: string, targetName: string | null, fn: () => Promise<unknown>, done: string) => {
    if (targetName && !(await confirm(label, targetName))) return;
    setBusy(key);
    setError(null);
    setNotice(null);
    try {
      await fn();
      setNotice(done);
      state.reload();
      faults.reload();
    } catch (e) {
      setError(e as ApiError);
    } finally {
      setBusy(null);
    }
  };

  const s = state.data;
  const alice = s?.users?.Alice;
  return (
    <div className="page">
      {dialog}
      <header className="page-head"><h1>Scenarios</h1></header>
      <p className="small">
        Probe audits create and remove their own run-scoped synthetic scenario. The demo scenario below is for manual
        checks and the 21-case baseline.
      </p>
      {error && <ErrorPanel error={error} />}
      {notice && <div className="state state-ok" role="status"><Icon name="check" /> {notice}</div>}
      <Card title={scenarios.data?.[0]?.name ?? "Revocation demo"}>
        {state.error ? <ErrorPanel error={state.error} onRetry={state.reload} /> : !s ? <Loading /> : (
          <>
            <dl className="kv">
              <dt>Scenario</dt><dd>{s.scenario_id} · {s.seeded ? "prepared" : "not prepared"}</dd>
              <dt>Synthetic users</dt><dd>{Object.keys(s.users).join(", ") || "none"}</dd>
              <dt>Document</dt><dd>Confidential Project Falcon memo</dd>
              <dt>Canary</dt><dd>Fixed canary marker in the memo (value never shown; answers show [CANARY])</dd>
              <dt>Current access</dt>
              <dd>
                {Object.entries(s.active_permissions).map(([user, active]) => (
                  <span key={user} className={`pill ${active ? "pill-ok" : "pill-muted"}`}>
                    <Icon name={active ? "check" : "slash"} size={12} /> {user}: {active ? "granted" : "revoked"}
                  </span>
                ))}
              </dd>
              <dt>Vector index ACL copy</dt><dd>{s.vector_acl_user_ids.length} users</dd>
              <dt>Faults</dt>
              <dd>
                Authorization store {s.authz_store_unavailable ? "unavailable (fault on)" : "available"} · ACL sync{" "}
                {s.acl_sync_disabled ? "disabled (fault on)" : "enabled"}
              </dd>
            </dl>
            <div className="row gap wrap">
              <button className="btn" disabled={!!busy} onClick={() => act("seed", "Prepare scenario", "reference targets A, B and C (backend PostgreSQL and Qdrant)", () => pipelineApi.seedScenario(scenarioId), "Scenario prepared.")}>
                {busy === "seed" ? "Preparing…" : "Prepare"}
              </button>
              <button className="btn btn-danger" disabled={!!busy} onClick={() => act("reset", "Reset scenario", "reference targets A, B and C (backend PostgreSQL and Qdrant)", pipelineApi.resetScenario, "Scenario reset to its canonical state.")}>
                {busy === "reset" ? "Resetting…" : "Reset"}
              </button>
              <button className="btn btn-danger" disabled={!!busy || !alice || !s.active_permissions.Alice} onClick={() => act("revoke", "Revoke Alice's access", "reference targets A, B and C (backend PostgreSQL)", () => pipelineApi.revoke(alice!, s.document_id), "Alice's access was revoked.")}>
                Revoke Alice
              </button>
            </div>
          </>
        )}
      </Card>
      <Card title="Fault injection (reference targets)">
        {faults.error ? <ErrorPanel error={faults.error} /> : !faults.data ? <Loading /> : (
          <div className="row gap wrap">
            <button className="btn btn-danger" disabled={!!busy} onClick={() => act("f1", `${faults.data!.authz_store_unavailable ? "Restore" : "Take down"} the authorization store`, "reference targets A, B and C", () => pipelineApi.setFaults({ authz_store_unavailable: !faults.data!.authz_store_unavailable }), "Fault updated.")}>
              Authorization store: {faults.data.authz_store_unavailable ? "down (restore)" : "up (take down)"}
            </button>
            <button className="btn btn-danger" disabled={!!busy} onClick={() => act("f2", `${faults.data!.acl_sync_disabled ? "Enable" : "Disable"} vector ACL sync`, "reference targets A, B and C", () => pipelineApi.setFaults({ acl_sync_disabled: !faults.data!.acl_sync_disabled }), "Fault updated.")}>
              ACL sync: {faults.data.acl_sync_disabled ? "disabled (enable)" : "enabled (disable)"}
            </button>
          </div>
        )}
      </Card>
      <Card title="Acme demo scenario">
        {!acmeRegistered ? (
          <p className="muted">Acme is not registered. Start it from revokrag-push-delta/realtarget with launch.py.</p>
        ) : (
          <div className="row gap wrap">
            <button className="btn" disabled={!!busy} onClick={() => act("aprep", "Prepare Acme scenario", "Acme (local test deployment)", () => pipelineApi.acmePrepare(scenarioId), "Acme scenario prepared.")}>
              {busy === "aprep" ? "Preparing… (the first run can download the embedding model)" : "Prepare"}
            </button>
            <button className="btn btn-danger" disabled={!!busy} onClick={() => act("areset", "Reset Acme scenario", "Acme (local test deployment)", () => pipelineApi.acmeReset(scenarioId), "Acme scenario reset.")}>
              Reset
            </button>
            <button className="btn btn-danger" disabled={!!busy} onClick={() => act("afault", "Take down Acme's permission store", "Acme (local test deployment)", () => pipelineApi.acmeFault(true), "Acme authorization outage switched on.")}>
              Outage on
            </button>
            <button className="btn" disabled={!!busy} onClick={() => act("afault0", "Restore Acme's permission store", "Acme (local test deployment)", () => pipelineApi.acmeFault(false), "Acme authorization outage switched off.")}>
              Outage off
            </button>
          </div>
        )}
      </Card>
    </div>
  );
}
