import type { CheckResult, Verdict } from "../../types";
import { VerdictBadge } from "../shared/VerdictBadge";

const NAMES: Record<string, string> = {
  authz_outage: "Outage check",
};

export function ChecksPanel({ checks }: { checks: Record<string, CheckResult> | undefined }) {
  const entries = Object.entries(checks ?? {});
  if (entries.length === 0) return <p>No checks run.</p>;
  return (
    <ul className="checks">
      {entries.map(([key, check]) => (
        <li key={key}>
          <div className="row gap wrap">
            <strong>{NAMES[key] ?? key}</strong>
            {check.verdict === "not_run" ? (
              <span className="pill pill-muted">Not run</span>
            ) : (
              <VerdictBadge verdict={check.verdict as Verdict} size="sm" />
            )}
            {check.fail_mode !== "unknown" && <span className="pill">{check.fail_mode === "fail_open" ? "Fails open" : "Fails closed"}</span>}
          </div>
          {check.reasons.map((r, i) => (
            <p key={i} className="small">{r}</p>
          ))}
        </li>
      ))}
    </ul>
  );
}
