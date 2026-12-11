export function fmtSeconds(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "unavailable";
  return `${value.toFixed(digits)} s`;
}

export function fmtMs(value: number | null | undefined): string {
  if (value === null || value === undefined) return "unavailable";
  return value >= 100 ? `${Math.round(value)} ms` : `${value.toFixed(1)} ms`;
}

export function fmtTime(value: string | null | undefined): string {
  if (!value) return "unavailable";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "unavailable";
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function shortId(id: string | null | undefined): string {
  return id ? id.slice(0, 8) : "unavailable";
}

export function profileLabel(profile: string | null | undefined): string {
  if (!profile) return "";
  return profile.replace(/-/g, " ");
}

export function targetLabel(targetId: string, profile?: string | null): string {
  if (targetId === "acme") return profile ? `Acme · ${profileLabel(profile)}` : "Acme";
  return `Target ${targetId}`;
}
