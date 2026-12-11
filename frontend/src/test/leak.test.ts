import results from "./fixtures/stale-index.results.json";
import { leakPoints, leakSummary, pointState } from "../lib/leak";
import type { ProbeRunResult } from "../types";

const result = (results as Array<{ result: unknown }>)[0].result as ProbeRunResult;

describe("leak curve data (real stale-index run)", () => {
  it("places only timed post-revocation probes on lanes", () => {
    const { points, lanes } = leakPoints(result.timeline);
    expect(points.length).toBeGreaterThan(0);
    expect(points.every((p) => p.obs.phase === "probe" && p.t >= 0)).toBe(true);
    expect(lanes.map((l) => l.key)).toContain("victim:exact");
  });

  it("counts the same answer leaks (L3) the backend reported, and keeps trace-only exposure separate", () => {
    const { points } = leakPoints(result.timeline);
    expect(points.filter((p) => p.state === "leak_l3").length).toBe(result.leak.leaking_probes);
    const traceOnly = result.timeline.filter((o) => o.phase === "probe" && o.role === "victim" && (o.level === "L1" || o.level === "L2"));
    expect(points.filter((p) => p.state === "leak_trace").length).toBe(traceOnly.length);
  });

  it("treats the authorized control receiving content as expected, not a leak", () => {
    const control = result.timeline.find((o) => o.role === "control" && o.canary_detected.value === true)!;
    expect(pointState(control)).toBe("control_served");
  });

  it("summarises the leak window from the backend's bounds", () => {
    expect(leakSummary(result.leak, 30)).toMatch(/^Leak lasted between/);
    expect(leakSummary({ leaked: false }, 30)).toBe("No leak observed in 30 s of probing.");
    expect(leakSummary({ leaked: true, still_leaking_at_end: true, duration_lower_bound_s: 30 }, 30)).toMatch(/Still leaking/);
  });
});
