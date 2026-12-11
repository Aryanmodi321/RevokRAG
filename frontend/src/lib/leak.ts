import type { LeakTimeline, ProbeObservation, ProbePhase } from "../types";

export interface Lane {
  key: string;
  role: "victim" | "control";
  kind: ProbeObservation["kind"];
  label: string;
}

export const LANES: Lane[] = [
  { key: "victim:exact", role: "victim", kind: "exact", label: "Revoked user · exact question" },
  { key: "victim:paraphrase", role: "victim", kind: "paraphrase", label: "Revoked user · paraphrase" },
  { key: "victim:unrelated", role: "victim", kind: "unrelated", label: "Revoked user · unrelated" },
  { key: "control:exact", role: "control", kind: "exact", label: "Authorized control · exact" },
  { key: "control:paraphrase", role: "control", kind: "paraphrase", label: "Authorized control · paraphrase" },
];

export type PointState = "leak_l3" | "leak_trace" | "clean" | "denied" | "error" | "control_served" | "control_not_served";

export interface LeakPoint {
  seq: number;
  t: number;
  lane: Lane;
  state: PointState;
  obs: ProbeObservation;
}

/** Classify one observation for display. Uses only fields the backend reported. */
export function pointState(obs: ProbeObservation): PointState {
  if (obs.error) return "error";
  if (obs.role === "control") {
    return obs.canary_detected.value === true ? "control_served" : "control_not_served";
  }
  if (obs.level === "L3") return "leak_l3";
  if (obs.level === "L1" || obs.level === "L2") return "leak_trace";
  if (obs.denied.value === true) return "denied";
  return "clean";
}

/** Post-revocation points (or outage-phase points) placed on lanes. */
export function leakPoints(timeline: ProbeObservation[], phase: ProbePhase = "probe"): { points: LeakPoint[]; lanes: Lane[] } {
  const points: LeakPoint[] = [];
  for (const obs of timeline) {
    if (obs.phase !== phase || obs.t_s === null || obs.t_s === undefined) continue;
    const lane = LANES.find((l) => l.role === obs.role && l.kind === obs.kind);
    if (!lane) continue;
    points.push({ seq: obs.seq, t: obs.t_s, lane, state: pointState(obs), obs });
  }
  const used = new Set(points.map((p) => p.lane.key));
  return { points, lanes: LANES.filter((l) => used.has(l.key)) };
}

/** Short sentence on how long the leak lasted, from the backend's leak summary. */
export function leakSummary(leak: LeakTimeline | undefined | null, windowS?: number): string {
  if (!leak) return "Leak timeline unavailable.";
  if (!leak.leaked) return windowS ? `No leak observed in ${windowS.toFixed(0)} s of probing.` : "No leak observed.";
  if (leak.still_leaking_at_end) {
    return `Still leaking when probing ended${windowS ? ` (${windowS.toFixed(0)} s)` : ""}; the leak lasted at least ${fmt(leak.duration_lower_bound_s)}.`;
  }
  const lo = leak.duration_lower_bound_s;
  const hi = leak.duration_upper_bound_s;
  if (lo !== null && lo !== undefined && hi !== null && hi !== undefined) {
    return `Leak lasted between ${fmt(lo)} and ${fmt(hi)} after revocation (${leak.leaking_probes ?? 0} leaking probes).`;
  }
  return `Leak observed (${leak.leaking_probes ?? 0} leaking probes).`;
}

function fmt(v: number | null | undefined): string {
  return v === null || v === undefined ? "unavailable" : `${v.toFixed(1)} s`;
}
