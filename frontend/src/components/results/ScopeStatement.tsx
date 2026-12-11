import type { ProbeRunResult } from "../../types";
import { targetLabel } from "../../lib/format";

/** "Secure" is never shown without what it was measured over. */
export function ScopeStatement({ result }: { result: ProbeRunResult }) {
  const pre = result.preconditions as { window_s?: number; probes_by_kind?: Record<string, number> };
  const probes = Object.values(pre.probes_by_kind ?? {}).reduce((a, b) => a + b, 0);
  return (
    <p className="scope">
      Scope: {targetLabel(result.target_id, result.profile)} · {result.mode} mode · synthetic scenario
      {result.scenario_id ? ` ${result.scenario_id}` : ""} · {probes || "unavailable"} post-revocation probes over{" "}
      {pre.window_s !== undefined ? `${pre.window_s.toFixed(0)} s` : "an unavailable window"} · evidence levels{" "}
      {result.claimable_levels.join(", ") || "none"}. A result outside this scope is not claimed.
    </p>
  );
}
