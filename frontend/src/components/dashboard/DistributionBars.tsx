import type { Verdict } from "../../types";

/** Horizontal bars with direct labels: one measure across a few categories. */
export function DistributionBars({ title, rows }: { title: string; rows: Array<{ key: string; label: string; value: number; verdict?: Verdict }> }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <div className="dist">
      <div className="small strong">{title}</div>
      {rows.map((r) => (
        <div key={r.key} className="dist-row" title={`${r.label}: ${r.value}`}>
          <span className="dist-label">{r.label}</span>
          <span className="dist-track">
            <span className={`dist-bar ${r.verdict ? `bar-${r.verdict}` : "bar-neutral"}`} style={{ width: `${(r.value / max) * 100}%` }} />
          </span>
          <span className="dist-value">{r.value}</span>
        </div>
      ))}
    </div>
  );
}
