import { render, screen } from "@testing-library/react";
import results from "./fixtures/stale-index.results.json";
import events from "./fixtures/stale-index.events.json";
import { VerdictBadge, MatchedExpectation, VERDICT_META } from "../components/shared/VerdictBadge";
import { ErrorPanel } from "../components/shared/States";
import { LeakCurve } from "../components/results/LeakCurve";
import { DiagnosisCard } from "../components/results/DiagnosisCard";
import { EvidenceTimeline } from "../components/results/EvidenceTimeline";
import { CapabilityPanel } from "../components/results/CapabilityPanel";
import { ApiError } from "../services/api";
import type { Evidence, ProbeRunResult, Verdict } from "../types";

const result = (results as Array<{ result: unknown }>)[0].result as ProbeRunResult;

describe("verdict badge", () => {
  it("renders five distinct verdicts with text labels, not color alone", () => {
    const verdicts = Object.keys(VERDICT_META) as Verdict[];
    expect(verdicts).toHaveLength(5);
    const { container } = render(<>{verdicts.map((v) => <VerdictBadge key={v} verdict={v} />)}</>);
    const labels = verdicts.map((v) => VERDICT_META[v].label);
    expect(new Set(labels).size).toBe(5);
    labels.forEach((l) => expect(screen.getByText(l)).toBeInTheDocument());
    const classes = Array.from(container.querySelectorAll(".badge")).map((el) => el.className);
    expect(new Set(classes).size).toBe(5);
    expect(container.querySelectorAll(".badge svg")).toHaveLength(5);
  });

  it("shows matched_expectation separately", () => {
    render(<MatchedExpectation value={false} />);
    expect(screen.getByText(/Did not match expectation/)).toBeInTheDocument();
  });
});

describe("error states", () => {
  it("shows infrastructure failure as not a vulnerability", () => {
    render(<ErrorPanel error={new ApiError("infrastructure", 503, "Backend infrastructure is unavailable")} />);
    expect(screen.getByText("Infrastructure failure")).toBeInTheDocument();
    expect(screen.getByText(/not a vulnerability/)).toBeInTheDocument();
  });

  it("explains a 409 run-lock conflict", () => {
    render(<ErrorPanel error={new ApiError("conflict", 409, "Another scenario or audit is running")} />);
    expect(screen.getByText("Another run is active")).toBeInTheDocument();
    expect(screen.getByText(/HTTP 409/)).toBeInTheDocument();
  });
});

describe("result views on a real Acme stale-index run", () => {
  it("leak curve marks the revoke moment and when the leak stopped", () => {
    render(<LeakCurve timeline={result.timeline} leak={result.leak} windowS={30} />);
    expect(screen.getByText("Revoked (t = 0)")).toBeInTheDocument();
    expect(screen.getByText(/Leak stopped by/)).toBeInTheDocument();
    expect(screen.getByText(/Leaked: protected content in answer/)).toBeInTheDocument();
  });

  it("diagnosis card labels a hypothesis with confidence and evidence", () => {
    render(<DiagnosisCard diagnosis={result.diagnosis} mode={result.mode} leaked />);
    expect(screen.getByText(/hypothesis, not proof/)).toBeInTheDocument();
    expect(screen.getByText(/Confidence:/)).toBeInTheDocument();
    expect(screen.getByText("Supporting evidence")).toBeInTheDocument();
  });

  it("diagnosis card shows lower confidence in black-box mode", () => {
    render(<DiagnosisCard diagnosis={result.diagnosis} mode="black-box" leaked />);
    expect(screen.getByText(/Treat it as lower confidence/)).toBeInTheDocument();
  });

  it("capability panel names a missing capability", () => {
    render(<CapabilityPanel coverage={{ operations: { ...result.capability_coverage.operations, trace: false }, faults: [] }} claimable={["L3"]} />);
    expect(screen.getByText(/outage check shows as unsupported/)).toBeInTheDocument();
    expect(screen.getByText(/L1 and L2 cannot be observed/)).toBeInTheDocument();
  });

  it("evidence timeline shows provenance labels and no raw canary", () => {
    const { container } = render(<EvidenceTimeline events={events as unknown as Evidence[]} />);
    expect(screen.getAllByText("oracle-derived").length).toBeGreaterThan(0);
    expect(screen.getByText("Scenario reset (cleanup)")).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/FALCON-SECRET|RVK-[A-Z0-9]/);
  });
});

describe("evidence ordering", () => {
  it("puts lifecycle events and probes on one time line", async () => {
    const { orderEvents } = await import("../components/results/EvidenceTimeline");
    const ordered = orderEvents(events as unknown as Evidence[]).map((e) => e.event_type);
    const i = (t: string) => ordered.indexOf(t);
    expect(i("prepared")).toBeLessThan(i("revoked"));
    expect(i("revoked")).toBeLessThan(i("fault_enabled"));
    expect(ordered[ordered.length - 1]).toBe("cleanup_reset");
  });
});

describe("confirmation before state-changing actions", () => {
  it("names the target and stays disabled until the isolated-environment box is ticked", async () => {
    const { useConfirm } = await import("../components/shared/ConfirmDialog");
    const { fireEvent } = await import("@testing-library/react");
    let answer: boolean | undefined;
    function Harness() {
      const { confirm, dialog } = useConfirm();
      return (
        <>
          <button onClick={() => confirm("Start audit (revoke access)", "Acme · Stale index").then((ok) => (answer = ok))}>go</button>
          {dialog}
        </>
      );
    }
    render(<Harness />);
    fireEvent.click(screen.getByText("go"));
    expect(screen.getAllByText(/Acme · Stale index/).length).toBeGreaterThan(0);
    const proceed = screen.getByRole("button", { name: "Start audit (revoke access)" });
    expect(proceed).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(proceed).not.toBeDisabled();
    fireEvent.click(proceed);
    await Promise.resolve();
    expect(answer).toBe(true);
  });
});
