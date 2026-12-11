import type { ProbeRunResult } from "../../types";
import { targetLabel } from "../../lib/format";

/** "Secure" is never shown without what it was measured over. */
export function ScopeStatement({ result }: { result: ProbeRunResult }) {
  const pre = result.preconditions as { window_s?: number; probes_by_kind?: Record<string, number> };
  const probes = Object.values(pre.probes_by_kind ?? {}).reduce((a, b) => a + b, 0);
  return (
    <p className="scope">
      Scope: {targetLabel(result.target_id, result.profile)}, {result.mode}, synthetic data, {probes || "no"} probes over{" "}
      {pre.window_s !== undefined ? `${pre.window_s.toFixed(0)} s` : "an unknown window"}, levels{" "}
      {result.claimable_levels.join(", ") || "none"}.
    </p>
  );
}
