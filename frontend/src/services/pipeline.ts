import type { AcmeProfiles, Faults, Scenario, ScenarioState, Session, Target, TargetHealth } from "../types";
import { get, post } from "./api";

export const pipelineApi = {
  session: () => get<Session>("/api/v1/session"),
  health: () => get<{ status: string; components: Record<string, string> }>("/health"),
  targets: () => get<Target[]>("/api/v1/targets"),
  targetHealth: (id: string) => get<TargetHealth>(`/api/v1/targets/${encodeURIComponent(id)}/health`),
  acmeProfiles: () => get<AcmeProfiles>("/api/v1/acme/profiles"),
  scenarios: () => get<Scenario[]>("/api/v1/scenarios"),
  scenarioState: () => get<ScenarioState>("/api/v1/state"),
  seedScenario: (id: string) => post<ScenarioState>(`/api/v1/scenarios/${encodeURIComponent(id)}/seed`),
  resetScenario: () => post<ScenarioState>("/api/v1/reset"),
  faults: () => get<Faults>("/api/v1/faults"),
  setFaults: (body: { authz_store_unavailable?: boolean; acl_sync_disabled?: boolean }) =>
    post<Faults>("/api/v1/faults", body),
  revoke: (user_id: string, document_id: string) =>
    post<{ authoritative_updated: boolean; vector_acl_synced: boolean }>("/api/v1/permissions/revoke", { user_id, document_id }),
  grant: (user_id: string, document_id: string) => post("/api/v1/permissions/grant", { user_id, document_id }),
  acmePrepare: (scenarioId: string) =>
    post<{ completed: boolean }>(`/api/v1/acme/scenarios/${encodeURIComponent(scenarioId)}/prepare`),
  acmeReset: (scenarioId: string) =>
    post<{ completed: boolean }>(`/api/v1/acme/scenarios/${encodeURIComponent(scenarioId)}/reset`),
  acmeFault: (enabled: boolean) =>
    post<{ authz_store_unavailable: boolean }>("/api/v1/acme/faults", { authz_store_unavailable: enabled }),
};
