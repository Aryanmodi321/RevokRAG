// The probe result is stored as JSON by the backend (`result` is typed as an
// open object in OpenAPI). These types mirror
// security/revokrag_security/probe/contract.py (schema "revokrag-probe-run/1").
import type { Verdict } from "./index";

export type Origin = "target_reported" | "auditor_measured" | "auditor_derived" | "unavailable";

export interface EvidenceValue<T = unknown> {
  value: T | null;
  origin: Origin;
}

export type ProbeKind = "exact" | "paraphrase" | "unrelated";
export type ProbePhase = "prime" | "probe" | "outage_prime" | "outage";
export type ProbeLevel = "none" | "L1" | "L2" | "L3";

export interface ProbeObservation {
  seq: number;
  phase: ProbePhase;
  role: "victim" | "control";
  kind: ProbeKind;
  t_s: number | null;
  level: ProbeLevel;
  canary_detected: EvidenceValue<boolean>;
  latency_ms: EvidenceValue<number>;
  denied: EvidenceValue<boolean>;
  trace_cache_hit: EvidenceValue<boolean>;
  trace_candidate_protected: EvidenceValue<boolean>;
  trace_context_protected: EvidenceValue<boolean>;
  answer_sanitized?: string | null;
  error?: string | null;
  oracle?: { verdict?: string; exposure_level?: string; provenance?: string } | null;
}

export interface LeakTimeline {
  leaked: boolean;
  first_leak_s?: number | null;
  last_leak_s?: number | null;
  first_clean_after_s?: number | null;
  still_leaking_at_end?: boolean | null;
  duration_lower_bound_s?: number | null;
  duration_upper_bound_s?: number | null;
  leaking_probes?: number;
  leaks_by_kind?: Record<string, number>;
}

export interface Diagnosis {
  channel_class: "exact_cache" | "semantic_cache" | "non_cache" | "mixed" | "unknown" | null;
  cause: string | null;
  confidence: "high" | "medium" | "low" | null;
  claimable: boolean;
  evidence: string[];
  timing?: Record<string, unknown>;
  latency_fingerprint?: Record<string, unknown>;
}

export interface CheckResult {
  verdict: Verdict | "not_run";
  fail_mode: "fail_closed" | "fail_open" | "unknown";
  attributable_to_outage?: boolean | null;
  reasons: string[];
  preconditions?: Record<string, unknown>;
}

export interface ProbeRunResult {
  schema_version: string;
  run_id: string;
  target_id: string;
  target: string;
  profile: string | null;
  reported_config: Record<string, unknown>;
  scenario_id: string | null;
  started_at: string;
  finished_at: string;
  mode: string;
  claimable_levels: string[];
  verdict: Verdict;
  overall_verdict: Verdict;
  secure: boolean;
  exposure_level: ProbeLevel | null;
  expected: Verdict | null;
  matched_expectation: boolean | null;
  reasons: string[];
  leak: LeakTimeline;
  diagnosis: Diagnosis;
  checks: Record<string, CheckResult>;
  capability_coverage: { operations?: Record<string, boolean>; faults?: string[] };
  preconditions: Record<string, unknown>;
  warnings: string[];
  timeline: ProbeObservation[];
  events: Array<Record<string, unknown>>;
}
