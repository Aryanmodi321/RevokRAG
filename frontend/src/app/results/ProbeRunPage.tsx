import { useApi } from "../../hooks/useApi";
import { resultsApi } from "../../services/results";
import { Card } from "../../components/shared/Card";
import { ErrorPanel, Loading, Partial } from "../../components/shared/States";
import { VerdictBadge, MatchedExpectation } from "../../components/shared/VerdictBadge";
import { ExposureIndicator, EXPOSURE_HELP } from "../../components/shared/ExposureIndicator";
import { RunStatus } from "../../components/shared/RunStatus";
import { ProgressPanel } from "../../components/experiments/ProgressPanel";
import { LeakCurve } from "../../components/results/LeakCurve";
import { DiagnosisCard } from "../../components/results/DiagnosisCard";
import { ChecksPanel } from "../../components/results/ChecksPanel";
import { CapabilityPanel } from "../../components/results/CapabilityPanel";
import { EvidenceTimeline } from "../../components/results/EvidenceTimeline";
import { ScopeStatement } from "../../components/results/ScopeStatement";
import { ReportExport } from "../../components/results/ReportExport";
import { Icon } from "../../components/shared/Icon";
import { fmtTime, shortId, targetLabel } from "../../lib/format";
import { href } from "../../lib/router";
import type { ProbeRunResult } from "../../types";

export function ProbeRunPage({ runId }: { runId: string }) {
  const run = useApi(() => resultsApi.probeAudit(runId), [runId], 2000);
  const active = run.data && (run.data.status === "running" || run.data.status === "pending");
  const finishedKey = run.data && !active ? run.data.status : "pending";
  const results = useApi(() => (active || !run.data ? Promise.resolve([]) : resultsApi.probeResults(runId)), [runId, finishedKey]);
  const events = useApi(() => (active || !run.data ? Promise.resolve([]) : resultsApi.probeEvents(runId)), [runId, finishedKey]);

  if (run.error) return <div className="page"><ErrorPanel error={run.error} onRetry={run.reload} /></div>;
  if (!run.data) return <div className="page"><Loading label="Loading run" /></div>;
  const r = run.data;
  const result = results.data?.[0]?.result as ProbeRunResult | undefined;
  const cfg = r.configuration as { window_s?: number; outage_check?: boolean };
  const infra = r.verdict === "infrastructure_failure";

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <div className="eyebrow"><a href={href("results")}>Results</a> / probe audit {shortId(r.run_id)}</div>
          <h1>{targetLabel(r.target_id, r.profile)}</h1>
          <div className="row gap wrap small">
            <RunStatus status={r.status} progress={r.progress} />
            <span>{r.mode} mode</span>
            <span>Started {fmtTime(r.started_at ?? r.created_at)}</span>
            {r.finished_at && <span>Finished {fmtTime(r.finished_at)}</span>}
          </div>
        </div>
        {!active && result && (
          <div className="row gap">
            <a className="btn btn-small" href={`${href("compare")}?a=${encodeURIComponent(r.run_id)}`}>Compare with…</a>
            <ReportExport name={`revokrag-probe-${shortId(r.run_id)}`} payload={{ run: r, results: results.data, events: events.data ?? [] }} />
          </div>
        )}
      </header>

      {active && (
        <Card title="Run in progress" className="card-active">
          <ProgressPanel run={r} windowS={cfg.window_s ?? 5} outageCheck={!!cfg.outage_check} startedAt={r.started_at ? Date.parse(r.started_at) : Date.now()} />
        </Card>
      )}

      {!active && (
        <Card className={infra ? "card-infra" : ""}>
          <div className="verdict-hero">
            <div>
              <div className="eyebrow">Overall verdict</div>
              <VerdictBadge verdict={r.verdict} size="lg" />
            </div>
            <div>
              <div className="eyebrow">Highest exposure (revoked user)</div>
              <ExposureIndicator level={r.exposure_level} claimable={result?.claimable_levels} />
              {r.exposure_level && <div className="small muted">{EXPOSURE_HELP[r.exposure_level]}</div>}
            </div>
            <div>
              <div className="eyebrow">Expectation</div>
              <MatchedExpectation value={r.matched_expectation} />
            </div>
          </div>
          {infra && (
            <p className="infra-note">
              <Icon name="plug" /> This run could not reach a reliable result because the target, backend or oracle failed.
              It is not evidence of a vulnerability, and not evidence of security either.
            </p>
          )}
          {result && result.verdict !== result.overall_verdict && (
            <p className="small">
              Revocation scenario alone: <VerdictBadge verdict={result.verdict} size="sm" />. The overall verdict also counts the extra checks below.
            </p>
          )}
          {result?.reasons?.map((reason, i) => <p key={i} className="small">{reason}</p>)}
          {(r.warnings ?? []).length > 0 && (
            <ul className="warnings">
              {(r.warnings ?? []).map((w, i) => <li key={i}><Icon name="warn" size={12} /> {w}</li>)}
            </ul>
          )}
          {result && <ScopeStatement result={result} />}
          {result?.mode === "black-box" && !infra && (
            <Partial>Black-box mode: only answers were inspected, so L1 (retrieval) and L2 (context) exposure cannot be observed.</Partial>
          )}
        </Card>
      )}

      {!active && infra && result && !result.timeline.some((o) => o.phase === "probe") ? (
        <Partial>The run stopped before probing, so there is no leak curve, diagnosis or capability report.</Partial>
      ) : !active && (results.error ? <ErrorPanel error={results.error} onRetry={results.reload} /> : results.loading && !result ? <Loading label="Loading result" /> : !result ? (
        <Partial>No result record was stored for this run. Evidence events below may still explain what happened.</Partial>
      ) : (
        <>
          <Card title="Leak over time">
            <LeakCurve timeline={result.timeline} leak={result.leak} windowS={cfg.window_s ?? Number((result.preconditions as { window_s?: number }).window_s)} />
          </Card>
          <div className="grid-2">
            <Card title="Diagnosis">
              <DiagnosisCard diagnosis={result.diagnosis} mode={result.mode} leaked={!!result.leak?.leaked} />
            </Card>
            <Card title="Additional checks">
              <ChecksPanel checks={result.checks} />
              {result.timeline.some((o) => o.phase === "outage") && (
                <LeakCurve timeline={result.timeline} phase="outage" title="Probes during the authorization outage" compact />
              )}
            </Card>
          </div>
          <Card title="Capability coverage">
            <CapabilityPanel coverage={result.capability_coverage} claimable={result.claimable_levels} />
            {Object.keys(result.reported_config ?? {}).length > 0 && (
              <details>
                <summary className="small">Configuration reported by the target</summary>
                <pre className="json">{JSON.stringify(result.reported_config, null, 2)}</pre>
              </details>
            )}
          </Card>
        </>
      ))}

      {!active && (
        <Card title="Evidence timeline">
          {events.error ? <ErrorPanel error={events.error} onRetry={events.reload} /> : !events.data ? <Loading /> : (
            <>
              {events.data.some((e) => e.event_type === "cleanup_reset" && (e.event_data as { ok?: boolean }).ok === true) ? (
                <div className="state state-ok"><Icon name="check" /> The scenario was reset after the run (cleanup confirmed).</div>
              ) : events.data.length > 0 ? (
                <div className="state state-infra"><Icon name="plug" /> No confirmed cleanup event: reset the target before the next audit.</div>
              ) : null}
              <EvidenceTimeline events={events.data} />
            </>
          )}
        </Card>
      )}
    </div>
  );
}
