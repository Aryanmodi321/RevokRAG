import type { ProbeProgress } from "../../types";

const PHASES: Record<string, string> = {
  starting: "Starting",
  preparing: "Preparing scenario",
  priming: "Priming",
  probing: "Probing after revoke",
  outage_priming: "Re-granting for outage check",
  outage_check: "Authorization-outage check",
  cleaning_up: "Cleaning up",
};

export function phaseLabel(phase: string | undefined): string {
  return (phase && PHASES[phase]) || "Running";
}

export function RunStatus({ status, progress }: { status: string; progress?: ProbeProgress | null }) {
  if (status === "pending") return <span className="status status-queued">Queued</span>;
  if (status === "running") {
    const cleaning = progress?.phase === "cleaning_up";
    return (
      <span className={`status ${cleaning ? "status-cleanup" : "status-running"}`}>
        {cleaning ? "Cleaning up" : phaseLabel(progress?.phase)}
      </span>
    );
  }
  if (status === "completed") return <span className="status status-done">Finished</span>;
  if (status === "failed") return <span className="status status-failed">Failed</span>;
  return <span className="status">{status}</span>;
}
