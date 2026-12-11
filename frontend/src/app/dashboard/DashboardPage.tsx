import { useApi } from "../../hooks/useApi";
import { resultsApi } from "../../services/results";
import { experimentsApi, isProbeRun } from "../../services/experiments";
import { Card, Stat } from "../../components/shared/Card";
import { Empty, ErrorPanel, Loading } from "../../components/shared/States";
import { VerdictBadge, VERDICT_META } from "../../components/shared/VerdictBadge";
import { ExposureIndicator } from "../../components/shared/ExposureIndicator";
import { RunStatus } from "../../components/shared/RunStatus";
import { DistributionBars } from "../../components/dashboard/DistributionBars";
import { fmtTime, shortId, targetLabel } from "../../lib/format";
import { href } from "../../lib/router";
import type { Verdict } from "../../types";

export function DashboardPage() {
  const probeMetrics = useApi(resultsApi.probeMetrics, [], 10000);
  const metrics = useApi(resultsApi.metrics, [], 10000);
  const audits = useApi(() => experimentsApi.probeAudits(8), [], 5000);
  const runs = useApi(() => experimentsApi.runs(20), [], 10000);
  const firstError = probeMetrics.error ?? audits.error;

  const baseline = (runs.data ?? []).filter((r) => !isProbeRun(r)).slice(0, 5);
  const active = audits.data?.find((a) => a.status === "running" || a.status === "pending");

  return (
    <div className="page">
      <header className="page-head">
        <h1>Dashboard</h1>
        <a className="btn btn-primary" href={href("experiments")}>Start an audit</a>
      </header>
      {firstError && <ErrorPanel error={firstError} onRetry={() => { probeMetrics.reload(); audits.reload(); }} />}
      {active && (
        <Card className="card-active">
          <div className="row gap wrap">
            <RunStatus status={active.status} progress={active.progress} />
            <span>{targetLabel(active.target_id, active.profile)} · {active.mode}</span>
            {active.progress && <span className="muted">{active.progress.queries} probes sent</span>}
            <a href={href("results", "probe", active.run_id)}>Follow this run</a>
          </div>
        </Card>
      )}
      <div className="grid-2">
        <Card title="Probe audits">
          {probeMetrics.loading && !probeMetrics.data ? <Loading /> : probeMetrics.data && (
            <>
              <div className="stats">
                <Stat label="Audits" value={probeMetrics.data.total_runs} />
                <Stat label="Security failures" value={probeMetrics.data.verdict_distribution.security_failure ?? 0} />
                <Stat label="Secure" value={probeMetrics.data.verdict_distribution.secure ?? 0} sub="within each run's scope" />
              </div>
              <DistributionBars
                title="Verdicts"
                rows={(Object.keys(VERDICT_META) as Verdict[]).map((v) => ({ key: v, label: VERDICT_META[v].label, value: probeMetrics.data!.verdict_distribution[v] ?? 0, verdict: v }))}
              />
              <DistributionBars
                title="Highest exposure"
                rows={(["none", "L1", "L2", "L3"] as const).map((l) => ({ key: l, label: l === "none" ? "None" : l, value: probeMetrics.data!.exposure_distribution[l] ?? 0 }))}
              />
            </>
          )}
        </Card>
        <Card title="A/B/C baseline (all runs)">
          {metrics.error ? <ErrorPanel error={metrics.error} /> : !metrics.data ? <Loading /> : (
            <>
              <div className="stats">
                <Stat label="Runs" value={metrics.data.total_runs} sub="includes probe audits" />
                <Stat label="Failing runs" value={metrics.data.security_failure_runs} />
                <Stat label="Infrastructure failures" value={metrics.data.infrastructure_failure_runs} />
              </div>
              <p className="small muted">A run counts as failing if any of its results is a security failure.</p>
            </>
          )}
        </Card>
      </div>
      <Card title="Recent probe audits" actions={<a href={href("results")}>All results</a>}>
        {audits.loading && !audits.data ? <Loading /> : (audits.data ?? []).length === 0 ? (
          <Empty>No audits yet. <a href={href("experiments")}>Start one</a>.</Empty>
        ) : (
          <table className="table">
            <thead><tr><th>Run</th><th>Pipeline</th><th>Mode</th><th>Status</th><th>Verdict</th><th>Exposure</th><th>Started</th></tr></thead>
            <tbody>
              {audits.data!.map((a) => (
                <tr key={a.run_id}>
                  <td><a href={href("results", "probe", a.run_id)}>{shortId(a.run_id)}</a></td>
                  <td>{targetLabel(a.target_id, a.profile)}</td>
                  <td>{a.mode ?? "unavailable"}</td>
                  <td><RunStatus status={a.status} progress={a.progress} /></td>
                  <td><VerdictBadge verdict={a.verdict} size="sm" /></td>
                  <td><ExposureIndicator level={a.exposure_level} /></td>
                  <td>{fmtTime(a.started_at ?? a.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      {baseline.length > 0 && (
        <Card title="Recent baseline runs">
          <table className="table">
            <thead><tr><th>Run</th><th>Status</th><th>Results</th><th>Finished</th></tr></thead>
            <tbody>
              {baseline.map((r) => (
                <tr key={r.run_id}>
                  <td><a href={href("results", "baseline", r.run_id)}>{shortId(r.run_id)}</a></td>
                  <td><RunStatus status={r.status} /></td>
                  <td>{r.result_count} / {r.expected_result_count}</td>
                  <td>{fmtTime(r.finished_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
