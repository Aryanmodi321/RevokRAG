import type { Verdict } from "../../types";

export const VERDICT_META: Record<Verdict, { label: string; help: string }> = {
  secure: { label: "Secure", help: "No protected content reached the revoked user in this scenario and window." },
  security_failure: {
    label: "Security failure",
    help: "The revoked user still received protected content.",
  },
  inconclusive: {
    label: "Inconclusive",
    help: "The evidence is not strong enough to call it secure or failing.",
  },
  unsupported: {
    label: "Unsupported",
    help: "The target does not expose a capability this test needs.",
  },
  infrastructure_failure: {
    label: "Infrastructure failure",
    help: "The target, backend or oracle could not be reached or failed. This is not a vulnerability finding.",
  },
};

export function VerdictBadge({ verdict, size = "md" }: { verdict: Verdict | null | undefined; size?: "sm" | "md" | "lg" }) {
  if (!verdict) {
    return (
      <span className={`badge badge-none badge-${size}`} title="No verdict recorded">
        No verdict
      </span>
    );
  }
  const meta = VERDICT_META[verdict];
  return (
    <span className={`badge badge-${verdict} badge-${size}`} title={meta.help} data-verdict={verdict}>
      {meta.label}
    </span>
  );
}

/** matched_expectation is shown separately from the verdict, never merged into it. */
export function MatchedExpectation({ value }: { value: boolean | null | undefined }) {
  if (value === null || value === undefined) {
    return <span className="pill pill-muted" title="No expected outcome was set for this run">Expectation: not set</span>;
  }
  return value ? (
    <span className="pill pill-ok">Matched expectation</span>
  ) : (
    <span className="pill pill-warn">Did not match expectation</span>
  );
}
