import { useEffect, useState } from "react";
import type { ProbeAudit } from "../../types";
import { Icon } from "../shared/Icon";

const STEPS: Array<{ key: string; label: string; phases: string[] }> = [
  { key: "prepare", label: "Prepare", phases: ["starting", "preparing"] },
  { key: "prime", label: "Prime", phases: ["priming"] },
  { key: "probe", label: "Revoke and probe", phases: ["probing"] },
  { key: "outage", label: "Outage check", phases: ["outage_priming", "outage_check"] },
  { key: "cleanup", label: "Clean up", phases: ["cleaning_up"] },
];

/** Progress as reported by the backend (phase and probe count). */
export function ProgressPanel({ run, windowS, outageCheck, startedAt }: { run?: ProbeAudit; windowS: number; outageCheck: boolean; startedAt: number }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const h = window.setInterval(() => setNow(Date.now()), 500);
    return () => window.clearInterval(h);
  }, []);
  const phase = run?.progress?.phase ?? "starting";
  const current = STEPS.findIndex((s) => s.phases.includes(phase));
  const revokedAt = run?.progress?.revoked_at ? Date.parse(run.progress.revoked_at) : null;
  const sinceRevoke = revokedAt ? Math.max(0, (now - revokedAt) / 1000) : null;
  const steps = outageCheck ? STEPS : STEPS.filter((s) => s.key !== "outage");
  return (
    <div className="progress" aria-live="polite">
      <ol className="stepper">
        {steps.map((s) => {
          const idx = STEPS.indexOf(s);
          const state = idx < current ? "done" : idx === current ? "now" : "todo";
          return (
            <li key={s.key} className={`step step-${state}`}>
              <Icon name={state === "done" ? "check" : state === "now" ? "spinner" : "clock"} size={12} /> {s.label}
            </li>
          );
        })}
      </ol>
      <div className="small">
        Elapsed {((now - startedAt) / 1000).toFixed(0)} s
        {run?.progress && ` · ${run.progress.queries} probes sent`}
        {phase === "probing" && sinceRevoke !== null && ` · ${Math.min(sinceRevoke, windowS).toFixed(0)} of ${windowS} s probing window`}
        {run?.progress?.time_limit_reached && " · run time limit reached, finishing cleanup"}
      </div>
      {phase === "probing" && sinceRevoke !== null && (
        <div className="bar" role="progressbar" aria-valuemin={0} aria-valuemax={windowS} aria-valuenow={Math.min(sinceRevoke, windowS)}>
          <span style={{ width: `${Math.min(100, (sinceRevoke / windowS) * 100)}%` }} />
        </div>
      )}
      {!run && <p className="small muted">Waiting for the backend to report the run…</p>}
    </div>
  );
}
