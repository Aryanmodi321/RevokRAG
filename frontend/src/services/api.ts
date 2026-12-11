import { tokenStore } from "../lib/tokenStore";

// Base URL: empty means same origin (the Vite dev/preview proxy forwards /api).
const BASE = (import.meta.env.VITE_API_URL ?? "").replace(/\/$/, "");

export type ApiErrorKind =
  | "unauthenticated" // 401
  | "forbidden" // 403
  | "not_found" // 404
  | "conflict" // 409: another run or scenario operation holds the lock
  | "validation" // 422
  | "infrastructure" // 5xx, backend or target unavailable: NOT a vulnerability
  | "network"; // backend unreachable

export class ApiError extends Error {
  constructor(
    public kind: ApiErrorKind,
    public status: number,
    message: string,
    public code?: string,
  ) {
    super(message);
  }
}

function kindFor(status: number): ApiErrorKind {
  if (status === 401) return "unauthenticated";
  if (status === 403) return "forbidden";
  if (status === 404) return "not_found";
  if (status === 409) return "conflict";
  if (status === 422) return "validation";
  return "infrastructure";
}

export async function request<T>(method: "GET" | "POST", path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = tokenStore.get();
  // Credentials go in the Authorization header only, never in a URL.
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let response: Response;
  try {
    response = await fetch(`${BASE}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
      credentials: "omit",
    });
  } catch (err) {
    if ((err as Error)?.name === "AbortError") throw err;
    throw new ApiError("network", 0, "The backend could not be reached");
  }
  let data: unknown = null;
  const text = await response.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    const detail = (data as { detail?: unknown } | null)?.detail;
    const code = (data as { code?: string } | null)?.code;
    const message = typeof detail === "string" ? detail : `Request failed (${response.status})`;
    throw new ApiError(kindFor(response.status), response.status, message, code);
  }
  return data as T;
}

export const get = <T>(path: string, signal?: AbortSignal) => request<T>("GET", path, undefined, signal);
export const post = <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {});
