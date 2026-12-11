import { useEffect, useMemo, useState } from "react";
import { useApi } from "../../hooks/useApi";
import { clearLocalRun, startProbeAudit, useLocalRun } from "../../hooks/useActiveRun";
import { experimentsApi } from "../../services/experiments";
import { pipelineApi } from "../../services/pipeline";
import { ApiError } from "../../services/api";
import { Card } from "../../components/shared/Card";
import { ErrorPanel, Loading } from "../../components/shared/States";
import { ProgressPanel } from "../../components/experiments/ProgressPanel";
import { VerdictBadge } from "../../components/shared/VerdictBadge";
import { Icon } from "../../components/shared/Icon";
import { useConfirm } from "../../components/shared/ConfirmDialog";
import { href, navigate, useRoute } from "../../lib/router";
import { profileLabel, targetLabel } from "../../lib/format";
import type { ProbeAuditRequest } from "../../types";

type CacheMode = "none" | "exact" | "semantic" | "revalidating";

export function ExperimentsPage() {
  const route = useRoute();
  const suites = useApi(experimentsApi.suites);
  const targets = useApi(pipelineApi.targets);
  const session = useApi(pipelineApi.session);
  const backendRuns = useApi(() => experimentsApi.probeAudits(5), [], 1500);
  const local = useLocalRun();

  const [suite, setSuite] = useState<"probe" | "baseline">("probe");
  const [targetId, setTargetId] = useState<string>(route.query.get("target") ?? "acme");
  const [mode, setMode] = useState<"trace-assisted" | "black-box">("trace-assisted");
  const [cacheMode, setCacheMode] = useState<CacheMode>("none");
  const [windowS, setWindowS] = useState(30);
  const [intervalS, setIntervalS] = useState(1);
  const [outage, setOutage] = useState(true);
  const [outageWindowS, setOutageWindowS] = useState(8);
  const [minProbes, setMinProbes] = useState(3);
  const [error, setError] = useState<ApiError | null>(null);
  const { confirm, dialog } = useConfirm();
  const [baselineBusy, setBaselineBusy] = useState(false);

  const acme = targets.data?.find((t) => t.target_id === "acme");
  useEffect(() => {
    if (targets.data && !targets.data.some((t) => t.target_id === targetId)) setTargetId(targets.data[0]?.target_id ?? "A");
  }, [targets.data, targetId]);

  const backendActive = backendRuns.data?.find((r) => r.status === "running" || r.status === "pending");
  const localActive = local?.status === "running";
  const followed = useMemo(() => {
    if (!local) return undefined;
    return backendRuns.data?.find((r) => r.created_at && Date.parse(r.created_at) >= local.startedAt - 5000 && r.target_id === local.request.target_id);
  }, [backendRuns.data, local]);

  useEffect(() => {
    if (local?.status === "finished" && local.result) {
      const id = local.result.run_id;
      clearLocalRun();
      navigate(href("results", "probe", id));
    } else if (local?.status === "failed" && local.error) {
      setError(local.error);
      clearLocalRun();
    }
  }, [local]);

  const isOperator = session.data?.role === "operator";
  const blockedReason = !session.data
    ? "Add an operator token in Settings to start runs."
    : !isOperator
      ? "Your token is a reader token. Starting runs needs the operator token."
      : backendActive || localActive
        ? "A run is already active. Only one audit can hold the run lock at a time."
        : null;

  const start = async () => {
    // An audit revokes access on the target and, with the outage check on,
    // takes its permission store down for a while: confirm like any other
    // revoke or fault injection.
    const target = targetLabel(targetId, targetId === "acme" ? acme?.profile ?? null : null);
    const action = outage ? "Start audit (revoke access and inject an authorization outage)" : "Start audit (revoke access)";
    if (!(await confirm(action, target))) return;
    setError(null);
    const body: ProbeAuditRequest = {
      target_id: targetId as ProbeAuditRequest["target_id"],
      profile: targetId === "acme" ? acme?.profile ?? null : null,
      mode,
      cache_mode: targetId === "acme" ? null : cacheMode,
      cache_strategy: cacheMode === "semantic" ? "semantic" : "exact",
      window_s: windowS,
      interval_s: intervalS,
      outage_check: outage,
      outage_window_s: outageWindowS,
      min_probes_per_kind: minProbes,
    };
    startProbeAudit(body).catch(() => undefined); // errors surface through the local run state
  };

  const startBaseline = async () => {
    if (!(await confirm("Run the 21-experiment baseline (revokes, injects faults, then resets)", "reference targets A, B and C (backend PostgreSQL and Qdrant)"))) return;
    setError(null);
    setBaselineBusy(true);
    try {
      const run = await experimentsApi.startBaseline();
      navigate(href("results", "baseline", run.run_id));
    } catch (e) {
      setError(e as ApiError);
    } finally {
      setBaselineBusy(false);
    }
  };

  const probeSuite = suites.data?.find((s) => s.suite_id === "post-revocation-probe-audit");
  const baselineSuite = suites.data?.find((s) => s.suite_id === "baseline-21");

  return (
    <div className="page">
      <header className="page-head"><h1>Experiments</h1></header>
      {dialog}
      {error && <ErrorPanel error={error} />}
      {(localActive || backendActive) && (
        <Card title="Run in progress" className="card-active">
          <div className="row gap wrap">
            <span>{targetLabel((followed ?? backendActive)?.target_id ?? local?.request.target_id ?? "", (followed ?? backendActive)?.profile ?? local?.request.profile)}</span>
            {(followed ?? backendActive) && <a href={href("results", "probe", (followed ?? backendActive)!.run_id)}>Open run page</a>}
          </div>
          <ProgressPanel
            run={followed ?? backendActive}
            windowS={local?.request.window_s ?? Number((backendActive?.configuration as { window_s?: number })?.window_s ?? windowS)}
            outageCheck={local?.request.outage_check ?? Boolean((backendActive?.configuration as { outage_check?: boolean })?.outage_check)}
            startedAt={local?.startedAt ?? (backendActive?.started_at ? Date.parse(backendActive.started_at) : Date.now())}
          />
          <p className="small muted">You can leave this page; the run continues on the backend.</p>
        </Card>
      )}
      <Card title="Suite">
        {suites.error ? <ErrorPanel error={suites.error} onRetry={suites.reload} /> : !suites.data ? <Loading /> : (
          <div className="row gap wrap" role="radiogroup" aria-label="Suite">
            <label className={`choice ${suite === "probe" ? "chosen" : ""}`}>
              <input type="radio" name="suite" checked={suite === "probe"} onChange={() => setSuite("probe")} disabled={!probeSuite?.available} />
              <strong>Post-revocation probe audit</strong>
              <span className="small">Prepare, prime, revoke, then probe for a time window and diagnose any leak.</span>
            </label>
            <label className={`choice ${suite === "baseline" ? "chosen" : ""}`}>
              <input type="radio" name="suite" checked={suite === "baseline"} onChange={() => setSuite("baseline")} disabled={!baselineSuite?.available} />
              <strong>21-experiment baseline</strong>
              <span className="small">Fixed A/B/C matrix: stale ACL, outage, controls and cache replay.</span>
            </label>
          </div>
        )}
      </Card>
      {suite === "probe" ? (
        <Card title="Probe audit settings">
          {targets.error ? <ErrorPanel error={targets.error} onRetry={targets.reload} /> : !targets.data ? <Loading /> : (
            <div className="form">
              <label>
                Pipeline
                <select value={targetId} onChange={(e) => setTargetId(e.target.value)}>
                  {targets.data.map((t) => (
                    <option key={t.target_id} value={t.target_id}>
                      {t.target_id === "acme" ? `Acme (profile: ${profileLabel(t.profile)})` : `Target ${t.target_id} · ${t.name}`}
                    </option>
                  ))}
                </select>
              </label>
              {targetId === "acme" ? (
                <p className="small">
                  Profile <strong>{profileLabel(acme?.profile)}</strong> is the one running now. To audit another profile,
                  relaunch Acme (see <a href={href("pipelines")}>Pipeline connections</a>).
                </p>
              ) : (
                <label>
                  Cache in front of the target
                  <select value={cacheMode} onChange={(e) => setCacheMode(e.target.value as CacheMode)}>
                    <option value="none">None</option>
                    <option value="exact">Exact-match cache</option>
                    <option value="semantic">Semantic cache</option>
                    <option value="revalidating">Revalidating cache</option>
                  </select>
                </label>
              )}
              <label>
                Evidence mode
                <select value={mode} onChange={(e) => setMode(e.target.value as typeof mode)}>
                  <option value="trace-assisted">Trace-assisted (L1, L2 and L3)</option>
                  <option value="black-box">Black-box (answers only: L3)</option>
                </select>
              </label>
              <label>Probing window (s)<input type="number" min={1} max={120} value={windowS} onChange={(e) => setWindowS(Number(e.target.value))} /></label>
              <label>Interval between probe rounds (s)<input type="number" min={0} max={10} step={0.5} value={intervalS} onChange={(e) => setIntervalS(Number(e.target.value))} /></label>
              <label>Minimum probes per query type<input type="number" min={1} max={20} value={minProbes} onChange={(e) => setMinProbes(Number(e.target.value))} /></label>
              <label className="check"><input type="checkbox" checked={outage} onChange={(e) => setOutage(e.target.checked)} /> Run the authorization-outage check</label>
              {outage && <label>Outage window (s)<input type="number" min={1} max={60} value={outageWindowS} onChange={(e) => setOutageWindowS(Number(e.target.value))} /></label>}
              {outage && targetId === "acme" && (
                <p className="small muted">The outage check shows as supported only if the running Acme exposes its fault hook (the default launch does).</p>
              )}
              <div className="row gap">
                <button className="btn btn-primary" onClick={start} disabled={!!blockedReason}>
                  Start audit
                </button>
                {blockedReason && <span className="small"><Icon name="lock" size={12} /> {blockedReason}</span>}
              </div>
            </div>
          )}
        </Card>
      ) : (
        <Card title="Run the baseline">
          <p className="small">Runs 21 fixed configurations on targets A, B and C and resets the demo scenario afterwards. It usually finishes in seconds.</p>
          <div className="row gap">
            <button className="btn btn-primary" onClick={startBaseline} disabled={!!blockedReason || baselineBusy}>
              {baselineBusy ? "Running…" : "Run 21 experiments"}
            </button>
            {blockedReason && <span className="small"><Icon name="lock" size={12} /> {blockedReason}</span>}
          </div>
        </Card>
      )}
      {backendRuns.data && backendRuns.data.length > 0 && (
        <Card title="Latest audits">
          <ul className="plain">
            {backendRuns.data.map((r) => (
              <li key={r.run_id}>
                <a href={href("results", "probe", r.run_id)}>{targetLabel(r.target_id, r.profile)}</a> <VerdictBadge verdict={r.verdict} size="sm" />
              </li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}
