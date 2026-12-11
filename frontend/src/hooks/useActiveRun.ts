import { useSyncExternalStore } from "react";
import { ApiError } from "../services/api";
import { experimentsApi } from "../services/experiments";
import type { ProbeAudit, ProbeAuditRequest } from "../types";

// The probe-audit POST returns only when the audit has finished. This module
// keeps that in-flight request alive across page changes so any page can show
// that a run is active (and disable Start), and the run page can follow it.

export interface LocalRun {
  request: ProbeAuditRequest;
  startedAt: number;
  status: "running" | "finished" | "failed";
  result?: ProbeAudit;
  error?: ApiError;
}

let current: LocalRun | null = null;
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());

export function startProbeAudit(request: ProbeAuditRequest): Promise<ProbeAudit> {
  if (current?.status === "running") {
    return Promise.reject(new ApiError("conflict", 409, "A run started from this browser is still active"));
  }
  current = { request, startedAt: Date.now(), status: "running" };
  emit();
  return experimentsApi.startProbeAudit(request).then(
    (result) => {
      current = { ...current!, status: "finished", result };
      emit();
      return result;
    },
    (err: unknown) => {
      const error = err instanceof ApiError ? err : new ApiError("network", 0, "Unexpected error");
      current = { ...current!, status: "failed", error };
      emit();
      throw error;
    },
  );
}

export function clearLocalRun(): void {
  if (current?.status !== "running") {
    current = null;
    emit();
  }
}

export function useLocalRun(): LocalRun | null {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => current,
  );
}
