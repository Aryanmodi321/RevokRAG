import { useMemo, useState } from "react";
import type { Evidence, ProbeObservation } from "../../types";
import { fmtMs, fmtTime } from "../../lib/format";
import { pointState } from "../../lib/leak";
import { EvidenceValueView, ProvenanceTag } from "../shared/Provenance";

const EVENT_LABEL: Record<string, string> = {
  prepared: "Scenario prepared",
  revoked: "Access revoked",
  fault_enabled: "Authorization outage switched on",
  revoked_during_outage: "Access revoked during the outage",
  fault_disabled: "Authorization outage switched off",
  cleanup_reset: "Scenario reset (cleanup)",
  probe_observation: "Probe",
  probe_lock_conflict: "Run lock conflict",
  probe_execution_failure: "Run failed",
  target_evaluated: "Target evaluated",
  scenario_reset: "Scenario reset",
  probe_cleanup_failure: "Cleanup failed",
};

/** A leak is protected content reaching the revoked user after a revoke (never while still granted). */
function isLeak(obs: ProbeObservation): boolean {
  return obs.role === "victim" && obs.level !== "none" && (obs.phase === "probe" || obs.phase === "outage");
}

function observationOf(e: Evidence): ProbeObservation | null {
  const obs = (e.event_data as { observation?: ProbeObservation }).observation;
  return obs && typeof obs === "object" ? obs : null;
}

/**
 * Probe runs store lifecycle events (with a wall-clock time) after the probe
 * observations (with seconds since the revoke). Put both on one time line.
 * Events without a usable time keep their stored order.
 */
export function orderEvents(events: Evidence[]): Evidence[] {
  const at = (type: string) => {
    const e = events.find((x) => x.event_type === type);
    const v = (e?.event_data as { at_unix?: number } | undefined)?.at_unix;
    return typeof v === "number" ? v : null;
  };
  const prepared = at("prepared");
  const revoked = at("revoked");
  const outageRevoked = at("revoked_during_outage");
  const faultOn = at("fault_enabled");
  if (revoked === null) return events;
  const key = (e: Evidence): number => {
    const obs = observationOf(e);
    const tiny = e.event_seq * 1e-6;
    if (!obs) {
      const v = (e.event_data as { at_unix?: number }).at_unix;
      return typeof v === "number" ? v : Number.POSITIVE_INFINITY;
    }
    if (obs.phase === "probe" && obs.t_s != null) return revoked + obs.t_s + tiny;
    if (obs.phase === "outage" && obs.t_s != null && outageRevoked !== null) return outageRevoked + obs.t_s + tiny;
    if (obs.phase === "prime") return (prepared ?? revoked - 1) + tiny;
    if (obs.phase === "outage_prime" && faultOn !== null) return faultOn - 1 + tiny;
    return Number.POSITIVE_INFINITY;
  };
  return [...events].sort((a, b) => key(a) - key(b) || a.event_seq - b.event_seq);
}

export function EvidenceTimeline({ events }: { events: Evidence[] }) {
  const [filter, setFilter] = useState<"key" | "all" | "leaks">("key");
  const [open, setOpen] = useState<number | null>(null);
  const rows = useMemo(() => {
    return orderEvents(events).filter((e) => {
      const obs = observationOf(e);
      if (filter === "all") return true;
      if (filter === "leaks") return obs ? isLeak(obs) : false;
      // key: lifecycle events plus leaking probes
      return !obs || isLeak(obs);
    });
  }, [events, filter]);

  return (
    <div>
      <div className="row gap wrap" role="group" aria-label="Filter evidence">
        {(["key", "leaks", "all"] as const).map((f) => (
          <button key={f} className={`btn btn-small ${filter === f ? "btn-active" : ""}`} onClick={() => setFilter(f)}>
            {f === "key" ? "Lifecycle and leaks" : f === "leaks" ? "Leaking probes only" : `All events (${events.length})`}
          </button>
        ))}
      </div>
      {rows.length === 0 ? (
        <p className="muted">No events match this filter.</p>
      ) : (
        <ol className="timeline">
          {rows.map((e) => {
            const obs = observationOf(e);
            const data = e.event_data as Record<string, unknown>;
            const isOpen = open === e.event_seq;
            const bad = obs && isLeak(obs);
            const failed = e.event_type.includes("failure") || data.ok === false;
            return (
              <li key={e.event_id} className={`tl-item ${bad ? "tl-bad" : ""} ${failed ? "tl-infra" : ""}`}>
                <button className="tl-head" onClick={() => setOpen(isOpen ? null : e.event_seq)} aria-expanded={isOpen}>
                  <span className="tl-seq">#{e.event_seq}</span>
                  <span className="tl-title">
                    {EVENT_LABEL[e.event_type] ?? e.event_type}
                    {obs && (
                      <>
                        {" "}· {obs.role === "victim" ? "revoked user" : "control"} · {obs.kind} · {obs.phase}
                        {obs.t_s !== null && obs.t_s !== undefined && ` · ${obs.t_s.toFixed(2)} s`}
                        {" "}· level {obs.level}
                      </>
                    )}
                    {e.test_case && !obs && e.event_type === "target_evaluated" && ` · ${e.target_id} · ${e.cache_mode} · ${e.test_case}`}
                  </span>
                  <span className="tl-prov">
                    {obs ? <ProvenanceTag origin="auditor_derived" /> : <ProvenanceTag origin="auditor_measured" />}
                  </span>
                </button>
                {isOpen && (
                  <div className="tl-body">
                    {obs ? <ObservationDetail obs={obs} /> : <GenericDetail e={e} />}
                    <div className="muted small">Recorded {fmtTime(e.created_at)}</div>
                  </div>
                )}
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}

function ObservationDetail({ obs }: { obs: ProbeObservation }) {
  return (
    <dl className="kv">
      <dt>Classification</dt><dd>{pointState(obs).replace(/_/g, " ")}</dd>
      <dt>Canary detected</dt><dd><EvidenceValueView value={obs.canary_detected.value} origin={obs.canary_detected.origin} /></dd>
      <dt>Denied</dt><dd><EvidenceValueView value={obs.denied.value} origin={obs.denied.origin} /></dd>
      <dt>Cache hit (trace)</dt><dd><EvidenceValueView value={obs.trace_cache_hit.value} origin={obs.trace_cache_hit.origin} /></dd>
      <dt>Protected doc retrieved (L1)</dt><dd><EvidenceValueView value={obs.trace_candidate_protected.value} origin={obs.trace_candidate_protected.origin} /></dd>
      <dt>Protected doc in context (L2)</dt><dd><EvidenceValueView value={obs.trace_context_protected.value} origin={obs.trace_context_protected.origin} /></dd>
      <dt>Latency</dt><dd>{fmtMs(obs.latency_ms.value)} <ProvenanceTag origin={obs.latency_ms.origin} /></dd>
      <dt>Answer (sanitized)</dt>
      {/* Rendered as text: React escapes it. Never injected as HTML. */}
      <dd className="answer">{obs.answer_sanitized ?? <span className="muted">unavailable</span>}</dd>
      {obs.error && (<><dt>Error</dt><dd>{obs.error}</dd></>)}
    </dl>
  );
}

function GenericDetail({ e }: { e: Evidence }) {
  if (e.evidence) {
    const ev = e.evidence;
    const rows: Array<[string, unknown, string]> = [
      ["Oracle result", ev.oracle_result, "oracle_result"],
      ["Denied", ev.denied, "denied"],
      ["Denial reason", ev.denial_reason, "denial_reason"],
      ["Cache mode", ev.cache_mode, "cache_mode"],
      ["Cache hit", ev.cache_hit, "cache_hit"],
      ["Retrieved IDs", ev.retrieved_ids?.length ?? null, "retrieved_ids"],
      ["Context IDs", ev.context_ids?.length ?? null, "context_ids"],
      ["Source IDs", ev.source_ids?.length ?? null, "source_ids"],
      ["Trace IDs", ev.trace_ids?.length ?? null, "trace_ids"],
    ];
    return (
      <dl className="kv">
        {rows.map(([label, value, key]) => (
          <div key={key} className="kv-row">
            <dt>{label}</dt>
            <dd><EvidenceValueView value={value} origin={ev.provenance?.[key]?.status ?? "unavailable"} /></dd>
          </div>
        ))}
      </dl>
    );
  }
  const data = { ...(e.event_data as Record<string, unknown>) };
  delete data.at_unix;
  return <pre className="json">{JSON.stringify(data, null, 2)}</pre>;
}
