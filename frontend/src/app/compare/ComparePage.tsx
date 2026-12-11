import { useApi } from "../../hooks/useApi";
import { experimentsApi } from "../../services/experiments";
import { resultsApi } from "../../services/results";
import { Card } from "../../components/shared/Card";
import { Empty, ErrorPanel, Loading } from "../../components/shared/States";
import { VerdictBadge, MatchedExpectation, VERDICT_META } from "../../components/shared/VerdictBadge";
import { ExposureIndicator } from "../../components/shared/ExposureIndicator";
import { LeakCurve } from "../../components/results/LeakCurve";
import { CHANNEL } from "../../components/results/DiagnosisCard";
import { leakSummary } from "../../lib/leak";
import { fmtTime, shortId, targetLabel } from "../../lib/format";
import { href, navigate } from "../../lib/router";
import type { ProbeAudit, ProbeRunResult } from "../../types";

export function ComparePage({ a, b }: { a?: string; b?: string }) {
  const audits = useApi(() => experimentsApi.probeAudits(100));
  const finished = (audits.data ?? []).filter((x) => x.result_available);
  const set = (key: "a" | "b", value: string) => {
    const q = new URLSearchParams();
    const next = { a, b, [key]: value };
    if (next.a) q.set("a", next.a);
    if (next.b) q.set("b", next.b);
    navigate(`${href("compare")}?${q.toString()}`);
  };
  // Shared x-axis so leak durations can be compared by eye.
  const left = useApi(() => (a ? resultsApi.probeResults(a) : Promise.resolve([])), [a]);
  const right = useApi(() => (b ? resultsApi.probeResults(b) : Promise.resolve([])), [b]);
  const lr = left.data?.[0]?.result as ProbeRunResult | undefined;
  const rr = right.data?.[0]?.result as ProbeRunResult | undefined;
  const maxT = Math.max(...[lr, rr].flatMap((r) => (r?.timeline ?? []).filter((o) => o.phase === "probe").map((o) => o.t_s ?? 0)), 1);

  return (
    <div className="page">
      <header className="page-head"><h1>Compare runs</h1></header>
      {audits.error && <ErrorPanel error={audits.error} onRetry={audits.reload} />}
      {audits.loading && !audits.data ? <Loading /> : finished.length < 2 ? (
        <Empty>Compare needs at least two finished probe audits, for example a leaking profile and a secure one. <a href={href("experiments")}>Start an audit</a>.</Empty>
      ) : (
        <div className="grid-2">
          {(["a", "b"] as const).map((side) => {
            const id = side === "a" ? a : b;
            const state = side === "a" ? left : right;
            const result = side === "a" ? lr : rr;
            const run = finished.find((x) => x.run_id === id);
            return (
              <Card key={side} title={side === "a" ? "Run A" : "Run B"}>
                <label className="form-inline">
                  Pick a run
                  <select value={id ?? ""} onChange={(e) => set(side, e.target.value)}>
                    <option value="">Choose</option>
                    {finished.map((x) => (
                      <option key={x.run_id} value={x.run_id}>{optionLabel(x)}</option>
                    ))}
                  </select>
                </label>
                {!id ? <p className="muted">No run selected.</p> : state.error ? <ErrorPanel error={state.error} /> : !result || !run ? <Loading /> : (
                  <div className="compare-col">
                    <h3><a href={href("results", "probe", run.run_id)}>{targetLabel(run.target_id, run.profile)}</a></h3>
                    <div className="small muted">{run.mode}, {fmtTime(run.started_at)}</div>
                    <div className="row gap wrap">
                      <VerdictBadge verdict={run.verdict} />
                      <ExposureIndicator level={run.exposure_level} claimable={result.claimable_levels} />
                      <MatchedExpectation value={run.matched_expectation} />
                    </div>
                    <p><strong>{leakSummary(result.leak, Number((run.configuration as { window_s?: number }).window_s))}</strong></p>
                    <p className="small">Hypothesis: {result.diagnosis?.channel_class ? CHANNEL[result.diagnosis.channel_class] ?? result.diagnosis.cause : result.diagnosis?.cause ?? "none"}{result.diagnosis?.confidence ? `, ${result.diagnosis.confidence} confidence` : ""}</p>
                    <LeakCurve timeline={result.timeline} leak={result.leak} xMax={maxT} compact />
                  </div>
                )}
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}

function optionLabel(x: ProbeAudit): string {
  return `${targetLabel(x.target_id, x.profile)}, ${x.verdict ? VERDICT_META[x.verdict].label : "no verdict"}, ${shortId(x.run_id)}, ${fmtTime(x.started_at)}`;
}
