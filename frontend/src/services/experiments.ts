import type { ProbeAudit, ProbeAuditRequest, Run, Suite } from "../types";
import { get, post } from "./api";

export const PROBE_SUITE = "post-revocation-probe-audit";

export const experimentsApi = {
  suites: () => get<Suite[]>("/api/v1/suites"),
  // The 21-case A/B/C baseline. Runs synchronously and returns the finished run.
  startBaseline: () => post<Run>("/api/v1/runs"),
  // Probe audit. The request returns when the audit has finished (it can take
  // minutes); poll `probeAudits` meanwhile for live progress.
  startProbeAudit: (body: ProbeAuditRequest) => post<ProbeAudit>("/api/v1/probe-audits", body),
  runs: (limit = 50) => get<Run[]>(`/api/v1/runs?limit=${limit}`),
  probeAudits: (limit = 50) => get<ProbeAudit[]>(`/api/v1/probe-audits?limit=${limit}`),
};

export function isProbeRun(run: Run): boolean {
  return (run.configuration as { suite_id?: string } | undefined)?.suite_id === PROBE_SUITE;
}
