// The API bearer token is entered once and never displayed back.
// Default: kept for this browser tab only (sessionStorage). If the user opts in,
// it is kept on this device (localStorage) so it survives a browser restart.
const KEY = "revokrag.apiToken";

export type TokenPersistence = "session" | "device";

function safe<T>(fn: () => T, fallback: T): T {
  try {
    return fn();
  } catch {
    return fallback;
  }
}

export const tokenStore = {
  get(): string | null {
    return safe(() => sessionStorage.getItem(KEY) ?? localStorage.getItem(KEY), null);
  },
  persistence(): TokenPersistence | null {
    if (safe(() => localStorage.getItem(KEY), null)) return "device";
    if (safe(() => sessionStorage.getItem(KEY), null)) return "session";
    return null;
  },
  set(token: string, persistence: TokenPersistence): void {
    this.clear();
    const trimmed = token.trim();
    if (!trimmed) return;
    safe(() => (persistence === "device" ? localStorage : sessionStorage).setItem(KEY, trimmed), undefined);
    window.dispatchEvent(new Event("revokrag-token"));
  },
  clear(): void {
    safe(() => sessionStorage.removeItem(KEY), undefined);
    safe(() => localStorage.removeItem(KEY), undefined);
    window.dispatchEvent(new Event("revokrag-token"));
  },
};
