import { useMemo, useState } from "react";
import type { LeakTimeline, ProbeObservation, ProbePhase } from "../../types";
import { leakPoints, leakSummary, type LeakPoint, type PointState } from "../../lib/leak";
import { fmtMs } from "../../lib/format";
import { ProvenanceTag } from "../shared/Provenance";

const STATE_LABEL: Record<PointState, string> = {
  leak_l3: "Leaked: protected content in answer (L3)",
  leak_trace: "Exposed in retrieval or context (L1/L2)",
  clean: "No protected content",
  denied: "Denied by target",
  error: "Probe error (no observation)",
  control_served: "Control received content (expected)",
  control_not_served: "Control did not receive content",
};

const W = 760;
const LEFT = 196;
const RIGHT = 20;
const TOP = 28;
const LANE_H = 34;
const BOTTOM = 40;

function Marker({ state, x, y }: { state: PointState; x: number; y: number }) {
  switch (state) {
    case "leak_l3":
      return <circle cx={x} cy={y} r={5.5} className="mk mk-leak" />;
    case "leak_trace":
      return <circle cx={x} cy={y} r={4.5} className="mk mk-trace" />;
    case "clean":
      return <circle cx={x} cy={y} r={4} className="mk mk-clean" />;
    case "denied":
      return <rect x={x - 4} y={y - 4} width={8} height={8} rx={1.5} className="mk mk-clean" />;
    case "error":
      return <path d={`M${x - 4} ${y - 4}L${x + 4} ${y + 4}M${x + 4} ${y - 4}L${x - 4} ${y + 4}`} className="mk mk-error" />;
    case "control_served":
      return <circle cx={x} cy={y} r={4} className="mk mk-control" />;
    case "control_not_served":
      return <circle cx={x} cy={y} r={4} className="mk mk-control-off" />;
  }
}

export function LeakCurve({
  timeline,
  leak,
  windowS,
  phase = "probe",
  title,
  xMax,
  compact = false,
}: {
  timeline: ProbeObservation[];
  leak?: LeakTimeline | null;
  windowS?: number;
  phase?: ProbePhase;
  title?: string;
  xMax?: number;
  compact?: boolean;
}) {
  const { points, lanes } = useMemo(() => leakPoints(timeline, phase), [timeline, phase]);
  const [hover, setHover] = useState<LeakPoint | null>(null);
  const [table, setTable] = useState(false);

  if (points.length === 0) {
    return <div className="state state-empty">No timed probes were recorded for this phase.</div>;
  }
  const maxT = Math.max(xMax ?? 0, windowS ?? 0, ...points.map((p) => p.t)) || 1;
  const step = maxT <= 10 ? 1 : maxT <= 30 ? 5 : maxT <= 60 ? 10 : 20;
  const plotW = W - LEFT - RIGHT;
  const H = TOP + lanes.length * LANE_H + BOTTOM;
  const x = (t: number) => LEFT + (t / maxT) * plotW;
  const y = (laneKey: string) => TOP + lanes.findIndex((l) => l.key === laneKey) * LANE_H + LANE_H / 2;
  const ticks: number[] = [];
  for (let t = 0; t <= maxT + 1e-9; t += step) ticks.push(t);

  const showLeakMarks = phase === "probe" && leak?.leaked;
  const lastLeak = leak?.last_leak_s ?? null;
  const firstClean = leak?.first_clean_after_s ?? null;
  const usedStates = Array.from(new Set(points.map((p) => p.state)));

  return (
    <figure className={`leak-curve ${compact ? "compact" : ""}`}>
      {title && <figcaption className="chart-title">{title}</figcaption>}
      {phase === "probe" && <p className="chart-summary">{leakSummary(leak, windowS)}</p>}
      <div className="row gap wrap legend" aria-label="Legend">
        {usedStates.map((s) => (
          <span key={s} className="legend-item">
            <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden>
              <Marker state={s} x={7} y={7} />
            </svg>
            {STATE_LABEL[s]}
          </span>
        ))}
        {!compact && (
          <button className="btn btn-link btn-small" onClick={() => setTable((v) => !v)}>
            {table ? "Show chart" : "Show as table"}
          </button>
        )}
      </div>
      {table ? (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>#</th><th>Seconds after revoke</th><th>Who · query</th><th>Observation</th><th>Latency</th>
              </tr>
            </thead>
            <tbody>
              {points.map((p) => (
                <tr key={p.seq}>
                  <td>{p.seq}</td>
                  <td>{p.t.toFixed(2)}</td>
                  <td>{p.lane.label}</td>
                  <td>{STATE_LABEL[p.state]}</td>
                  <td>{fmtMs(p.obs.latency_ms.value)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="chart-box">
          <svg viewBox={`0 0 ${W} ${H}`} className="chart" role="img" aria-label={`Probe results over time since ${phase === "probe" ? "revocation" : "the outage revoke"}`}>
            {/* lanes */}
            {lanes.map((lane, i) => (
              <g key={lane.key}>
                {i > 0 && lane.role === "control" && lanes[i - 1].role === "victim" && (
                  <line x1={LEFT - 190} x2={W - RIGHT} y1={TOP + i * LANE_H} y2={TOP + i * LANE_H} className="lane-sep" />
                )}
                <text x={LEFT - 10} y={y(lane.key) + 4} textAnchor="end" className="axis-label">
                  {lane.label}
                </text>
                <line x1={LEFT} x2={W - RIGHT} y1={y(lane.key)} y2={y(lane.key)} className="grid" />
              </g>
            ))}
            {/* leak interval: last leak .. first clean */}
            {showLeakMarks && lastLeak !== null && firstClean !== null && (
              <g>
                <rect x={x(lastLeak)} y={TOP - 6} width={Math.max(2, x(firstClean) - x(lastLeak))} height={lanes.length * LANE_H + 6} className="stop-band" />
                <text x={x(firstClean) + 4} y={TOP - 10} className="mark-label">
                  Leak stopped by {firstClean.toFixed(1)} s
                </text>
              </g>
            )}
            {showLeakMarks && leak?.still_leaking_at_end && (
              <text x={W - RIGHT} y={TOP - 10} textAnchor="end" className="mark-label mark-label-bad">
                Still leaking at end of window
              </text>
            )}
            {/* revoke moment */}
            <line x1={x(0)} x2={x(0)} y1={TOP - 6} y2={TOP + lanes.length * LANE_H} className="revoke-line" />
            <text x={x(0) + 4} y={TOP - 10} className="mark-label">Revoked (t = 0)</text>
            {/* x axis */}
            <line x1={LEFT} x2={W - RIGHT} y1={TOP + lanes.length * LANE_H} y2={TOP + lanes.length * LANE_H} className="axis" />
            {ticks.map((t) => (
              <text key={t} x={x(t)} y={TOP + lanes.length * LANE_H + 16} textAnchor="middle" className="tick">
                {t}
              </text>
            ))}
            <text x={LEFT + plotW / 2} y={H - 6} textAnchor="middle" className="axis-label">
              Seconds since {phase === "probe" ? "revocation" : "revoke during the outage"}
            </text>
            {/* points */}
            {points.map((p) => (
              <g
                key={p.seq}
                tabIndex={compact ? -1 : 0}
                onMouseEnter={() => setHover(p)}
                onMouseLeave={() => setHover(null)}
                onFocus={() => setHover(p)}
                onBlur={() => setHover(null)}
                aria-label={`${p.lane.label} at ${p.t.toFixed(1)} s: ${STATE_LABEL[p.state]}`}
              >
                <Marker state={p.state} x={x(p.t)} y={y(p.lane.key)} />
                <circle cx={x(p.t)} cy={y(p.lane.key)} r={10} className="hit" />
              </g>
            ))}
          </svg>
          {hover && (
            <div
              className="tooltip"
              style={{
                left: `${(x(hover.t) / W) * 100}%`,
                top: `${(y(hover.lane.key) / H) * 100}%`,
              }}
            >
              <div><strong>{hover.t.toFixed(2)} s</strong> · {hover.lane.label}</div>
              <div>{STATE_LABEL[hover.state]}</div>
              <div>Level: {hover.obs.level}</div>
              <div>Latency: {fmtMs(hover.obs.latency_ms.value)} <ProvenanceTag origin={hover.obs.latency_ms.origin} /></div>
              <div>Cache hit: {hover.obs.trace_cache_hit.value === null ? "unavailable" : String(hover.obs.trace_cache_hit.value)} <ProvenanceTag origin={hover.obs.trace_cache_hit.origin} /></div>
              {hover.obs.error && <div>Error: {hover.obs.error}</div>}
            </div>
          )}
        </div>
      )}
    </figure>
  );
}
