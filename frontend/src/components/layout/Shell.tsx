import type { ReactNode } from "react";
import { href } from "../../lib/router";
import { useLocalRun } from "../../hooks/useActiveRun";
import { tokenStore } from "../../lib/tokenStore";
import { Icon } from "../shared/Icon";
import { phaseLabel } from "../shared/RunStatus";
import { useApi } from "../../hooks/useApi";
import { experimentsApi } from "../../services/experiments";

const NAV: Array<[string, string]> = [
  ["dashboard", "Dashboard"],
  ["pipelines", "Pipeline connections"],
  ["scenarios", "Scenarios"],
  ["experiments", "Experiments"],
  ["results", "Results"],
  ["compare", "Compare"],
  ["settings", "Settings"],
];

export function Shell({ section, children }: { section: string; children: ReactNode }) {
  const local = useLocalRun();
  const hasToken = !!tokenStore.get();
  // Any run active on the backend, including ones started elsewhere.
  const active = useApi(() => (hasToken ? experimentsApi.probeAudits(5) : Promise.resolve([])), [hasToken, local?.status], 3000);
  const running = active.data?.find((r) => r.status === "running" || r.status === "pending");
  return (
    <div className="shell">
      <div className="safety-banner" role="note">
        <Icon name="lock" size={12} /> Audits run only on isolated, authorized test environments with synthetic data.
      </div>
      <div className="shell-body">
        <nav className="sidebar" aria-label="Main">
          <a className="brand" href={href("dashboard")}>
            RevokRAG
            <span className="brand-sub">Revocation audit console</span>
          </a>
          <ul>
            {NAV.map(([key, label]) => (
              <li key={key}>
                <a href={href(key)} className={section === key ? "active" : ""} aria-current={section === key ? "page" : undefined}>
                  {label}
                </a>
              </li>
            ))}
          </ul>
          {(running || local?.status === "running") && (
            <a className="active-run" href={running ? href("results", "probe", running.run_id) : href("experiments")}>
              <Icon name="spinner" /> Run active
              <span className="small">{running ? phaseLabel(running.progress?.phase) : "Starting"}</span>
            </a>
          )}
          {!hasToken && (
            <a className="token-hint" href={href("settings")}>
              <Icon name="info" size={12} /> Add an API token in Settings
            </a>
          )}
        </nav>
        <main className="content">{children}</main>
      </div>
    </div>
  );
}
