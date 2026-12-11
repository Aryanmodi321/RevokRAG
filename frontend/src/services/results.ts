import type { Comparison, DashboardMetrics, Evidence, ProbeAudit, ProbeAuditMetrics, ProbeAuditResult, Result, Run } from "../types";
import { get } from "./api";

const id = encodeURIComponent;

export const resultsApi = {
  run: (runId: string) => get<Run>(`/api/v1/runs/${id(runId)}`),
  runResults: (runId: string) => get<Result[]>(`/api/v1/runs/${id(runId)}/results`),
  runEvents: (runId: string) => get<Evidence[]>(`/api/v1/runs/${id(runId)}/events`),
  compare: (runId: string) => get<Comparison>(`/api/v1/compare?run_id=${id(runId)}`),
  metrics: () => get<DashboardMetrics>("/api/v1/metrics"),
  probeAudit: (runId: string) => get<ProbeAudit>(`/api/v1/probe-audits/${id(runId)}`),
  probeResults: (runId: string) => get<ProbeAuditResult[]>(`/api/v1/probe-audits/${id(runId)}/results`),
  probeEvents: (runId: string) => get<Evidence[]>(`/api/v1/probe-audits/${id(runId)}/events`),
  probeMetrics: () => get<ProbeAuditMetrics>("/api/v1/probe-audits/metrics"),
};
