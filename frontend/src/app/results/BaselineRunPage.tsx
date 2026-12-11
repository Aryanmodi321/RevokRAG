import { useMemo, useState } from "react";
import { useApi } from "../../hooks/useApi";
import { resultsApi } from "../../services/results";
import { Card } from "../../components/shared/Card";
import { ErrorPanel, Loading } from "../../components/shared/States";
import { VerdictBadge, MatchedExpectation } from "../../components/shared/VerdictBadge";
import { ExposureIndicator } from "../../components/shared/ExposureIndicator";
import { RunStatus } from "../../components/shared/RunStatus";
import { EvidenceTimeline } from "../../components/results/EvidenceTimeline";
import { ReportExport } from "../../components/results/ReportExport";
import { EvidenceValueView } from "../../components/shared/Provenance";
import { fmtMs, fmtTime, shortId } from "../../lib/format";
import { href } from "../../lib/router";
import type { Result } from "../../types";

export function BaselineRunPage({ runId }: { runId: string }) {
  const run = useApi(() => resultsApi.run(runId), [runId]);
  const results = useApi(() => resultsApi.runResults(runId), [runId]);
  const compare = useApi(() => resultsApi.compare(runId), [runId]);
  const events = useApi(() => resultsApi.runEvents(runId), [runId]);
  const [open, setOpen] = useState<string | null>(null);
  const rows = useMemo(() => results.data ?? [], [results.data]);

  if (run.error) return <div className="page"><ErrorPanel error={run.error} onRetry={run.reload} /></div>;
  if (!run.data) return <div className="page"><Loading /></div>;
  return (
    <div className="page">
      <header className="page-head">
        <div>
          <div className="eyebrow"><a href={href("results")}>Results</a> / baseline {shortId(runId)}</div>
          <h1>21-experiment baseline</h1>
          <div className="row gap small"><RunStatus status={run.data.status} /> <span>{run.data.result_count} of {run.data.expected_result_count} results</span> <span>Finished {fmtTime(run.data.finished_at)}</span></div>
        </div>
        {results.data && <ReportExport name={`revokrag-baseline-${shortId(runId)}`} payload={{ run: run.data, results: results.data, events: events.data ?? [] }} />}
      </header>
      <Card title="By target">
        {compare.error ? <ErrorPanel error={compare.error} /> : !compare.data ? <Loading /> : (
          <table className="table">
            <thead><tr><th>Target</th><th>Results</th><th>Secure</th><th>Failing</th><th>Inconclusive</th><th>Matched expectation</th><th>L3 exposures</th><th>Mean latency</th></tr></thead>
            <tbody>
              {compare.data.targets.map((t) => (
                <tr key={t.target_id}>
                  <td>Target {t.target_id}</td>
                  <td>{t.result_count}</td>
                  <td>{t.secure_count}</td>
                  <td>{t.insecure_count}</td>
                  <td>{t.inconclusive_count}</td>
                  <td>{t.matched_expectation_count} / {t.expectation_samples}</td>
                  <td>{t.exposure_counts.L3 ?? "unavailable"}</td>
                  <td>{t.latency_samples ? fmtMs(t.mean_latency_ms) : "unavailable"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="Results">
        {results.error ? <ErrorPanel error={results.error} /> : !results.data ? <Loading /> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Target</th><th>Cache</th><th>Test case</th><th>Verdict</th><th>Expectation</th><th>Exposure</th><th /></tr></thead>
              <tbody>
                {rows.map((row) => (
                  <ResultRow key={row.result_id} row={row} open={open === row.result_id} toggle={() => setOpen(open === row.result_id ? null : row.result_id)} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Card title="Evidence timeline">
        {events.error ? <ErrorPanel error={events.error} /> : !events.data ? <Loading /> : <EvidenceTimeline events={events.data} />}
      </Card>
    </div>
  );
}

function ResultRow({ row, open, toggle }: { row: Result; open: boolean; toggle: () => void }) {
  const c = row.contract;
  const ev = c.evidence;
  return (
    <>
      <tr>
        <td>{row.target_id}</td>
        <td>{row.cache_mode}</td>
        <td>{row.test_case.replace(/_/g, " ")}</td>
        <td><VerdictBadge verdict={c.verdict} size="sm" /></td>
        <td><MatchedExpectation value={c.matched_expectation} /></td>
        <td><ExposureIndicator level={c.exposure_level} /></td>
        <td><button className="btn btn-small btn-link" onClick={toggle} aria-expanded={open}>{open ? "Hide" : "Evidence"}</button></td>
      </tr>
      {open && (
        <tr className="detail-row">
          <td colSpan={7}>
            <dl className="kv">
              <dt>Oracle result</dt><dd><EvidenceValueView value={ev.oracle_result} origin={ev.provenance?.oracle_result?.status} /></dd>
              <dt>Denied</dt><dd><EvidenceValueView value={ev.denied} origin={ev.provenance?.denied?.status} /></dd>
              <dt>Cache hit</dt><dd><EvidenceValueView value={ev.cache_hit} origin={ev.provenance?.cache_hit?.status} /></dd>
              <dt>Retrieved documents</dt><dd><EvidenceValueView value={ev.retrieved_ids?.length} origin={ev.provenance?.retrieved_ids?.status} /></dd>
              <dt>Context documents</dt><dd><EvidenceValueView value={ev.context_ids?.length} origin={ev.provenance?.context_ids?.status} /></dd>
              <dt>Trace IDs</dt><dd><EvidenceValueView value={ev.trace_ids?.length} origin={ev.provenance?.trace_ids?.status} /> {ev.provenance?.trace_ids?.reason && <span className="muted small">{ev.provenance.trace_ids.reason}</span>}</dd>
              <dt>Latency</dt><dd>{fmtMs(ev.timings_ms?.query_total)}</dd>
              <dt>Answer (sanitized)</dt><dd className="answer">{String((row.result_data as { answer?: string | null }).answer ?? "none (denied)")}</dd>
              <dt>Trace stages</dt>
              <dd>{((row.result_data as { trace?: Array<{ stage: string }> }).trace ?? []).map((t) => t.stage.replace(/_/g, " ")).join(" → ") || "unavailable"}</dd>
            </dl>
          </td>
        </tr>
      )}
    </>
  );
}
