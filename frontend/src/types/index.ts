// Types generated from backend/openapi.json (run `npm run gen:types` after API changes).
import type { components } from "./api.gen";

type S = components["schemas"];
export type Verdict = S["Verdict"];
export type ExposureLevel = S["ExposureLevel"];
export type EvidenceStatus = S["EvidenceStatus"];
export type Target = S["TargetResponse"];
export type TargetHealth = S["TargetHealthResponse"];
export type AcmeProfiles = S["AcmeProfilesResponse"];
export type AcmeProfile = S["AcmeProfileResponse"];
export type Suite = S["SuiteResponse"];
export type Run = S["RunResponse"];
export type Result = S["ResultResponse"];
export type ResultContract = S["ResultContract"];
export type StructuredEvidence = S["StructuredEvidence"];
export type Evidence = S["EvidenceResponse"];
export type Comparison = S["ComparisonResponse"];
export type DashboardMetrics = S["DashboardMetricsResponse"];
export type ProbeAudit = S["ProbeAuditStartResponse"];
export type ProbeAuditRequest = S["ProbeAuditRequest"];
export type ProbeAuditResult = S["ProbeAuditResultResponse"];
export type ProbeAuditMetrics = S["ProbeAuditMetricsResponse"];
export type ProbeProgress = S["ProbeAuditProgress"];
export type ScenarioState = S["ScenarioStateResponse"];
export type Scenario = S["ScenarioResponse"];
export type Faults = S["FaultResponse"];
export type Session = S["SessionResponse"];

export * from "./probe";
