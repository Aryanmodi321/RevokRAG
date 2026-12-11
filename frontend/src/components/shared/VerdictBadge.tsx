import type { Verdict } from "../../types";
import { Icon } from "./Icon";

export const VERDICT_META: Record<Verdict, { label: string; icon: Parameters<typeof Icon>[0]["name"]; help: string }> = {
  secure: { label: "Secure", icon: "check", help: "No protected content reached the revoked user in this scenario and window." },
  security_failure: {
    label: "Security failure",
    icon: "cross",
    help: "The revoked user still received protected content.",
  },
  inconclusive: {
    label: "Inconclusive",
    icon: "question",
    help: "The evidence is not strong enough to call it secure or failing (for example too few probes, or controls did not behave as expected).",
  },
  unsupported: {
    label: "Unsupported",
    icon: "slash",
    help: "The target does not expose a capability this test needs.",
  },
  infrastructure_failure: {
    label: "Infrastructure failure",
    icon: "plug",
    help: "The target, backend or oracle could not be reached or failed. This is not a vulnerability finding.",
  },
};

export function VerdictBadge({ verdict, size = "md" }: { verdict: Verdict | null | undefined; size?: "sm" | "md" | "lg" }) {
  if (!verdict) {
    return (
      <span className={`badge badge-none badge-${size}`} title="No verdict recorded">
        <Icon name="clock" /> No verdict
      </span>
    );
  }
  const meta = VERDICT_META[verdict];
  return (
    <span className={`badge badge-${verdict} badge-${size}`} title={meta.help} data-verdict={verdict}>
      <Icon name={meta.icon} /> {meta.label}
    </span>
  );
}

/** matched_expectation is shown separately from the verdict, never merged into it. */
export function MatchedExpectation({ value }: { value: boolean | null | undefined }) {
  if (value === null || value === undefined) {
    return <span className="pill pill-muted" title="No expected outcome was set for this run">Expectation: not set</span>;
  }
  return value ? (
    <span className="pill pill-ok"><Icon name="check" size={12} /> Matched expectation</span>
  ) : (
    <span className="pill pill-warn"><Icon name="warn" size={12} /> Did not match expectation</span>
  );
}
