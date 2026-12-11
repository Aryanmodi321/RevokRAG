import { useApi } from "../../hooks/useApi";
import { experimentsApi, isProbeRun } from "../../services/experiments";
import { Card } from "../../components/shared/Card";
import { Empty, ErrorPanel, Loading } from "../../components/shared/States";
import { VerdictBadge, MatchedExpectation } from "../../components/shared/VerdictBadge";
import { ExposureIndicator } from "../../components/shared/ExposureIndicator";
import { RunStatus } from "../../components/shared/RunStatus";
import { fmtTime, shortId, targetLabel } from "../../lib/format";
import { href } from "../../lib/router";

export function ResultsPage() {
  const audits = useApi(() => experimentsApi.probeAudits(100), [], 5000);
  const runs = useApi(() => experimentsApi.runs(100));
  const baseline = (runs.data ?? []).filter((r) => !isProbeRun(r));
  return (
    <div className="page">
      <header className="page-head">
        <h1>Results</h1>
        <a className="btn" href={href("compare")}>Compare two runs</a>
      </header>
      <Card title="Probe audits">
        {audits.error ? <ErrorPanel error={audits.error} onRetry={audits.reload} /> : !audits.data ? <Loading /> :
          audits.data.length === 0 ? <Empty>No probe audits yet. <a href={href("experiments")}>Start one</a>.</Empty> : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Run</th><th>Pipeline</th><th>Mode</th><th>Status</th><th>Verdict</th><th>Expectation</th><th>Exposure</th><th>Started</th></tr></thead>
                <tbody>
                  {audits.data.map((a) => (
                    <tr key={a.run_id}>
                      <td><a href={href("results", "probe", a.run_id)}>{shortId(a.run_id)}</a></td>
                      <td>{targetLabel(a.target_id, a.profile)}</td>
                      <td>{a.mode ?? "unavailable"}</td>
                      <td><RunStatus status={a.status} progress={a.progress} /></td>
                      <td><VerdictBadge verdict={a.verdict} size="sm" /></td>
                      <td><MatchedExpectation value={a.matched_expectation} /></td>
                      <td><ExposureIndicator level={a.exposure_level} /></td>
                      <td>{fmtTime(a.started_at ?? a.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </Card>
      <Card title="Baseline runs (21 experiments)">
        {runs.error ? <ErrorPanel error={runs.error} /> : !runs.data ? <Loading /> :
          baseline.length === 0 ? <Empty>No baseline runs yet.</Empty> : (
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
          )}
      </Card>
    </div>
  );
}
