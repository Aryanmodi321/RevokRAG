import type { ReactNode } from "react";
import { ApiError } from "../../services/api";
import { href } from "../../lib/router";
import { Icon } from "./Icon";

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <div className="state state-loading" role="status">
      <Icon name="spinner" /> {label}…
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="state state-empty">{children}</div>;
}

/** Error panel. Infrastructure problems are styled apart from security findings. */
export function ErrorPanel({ error, onRetry }: { error: ApiError; onRetry?: () => void }) {
  const infra = error.kind === "infrastructure" || error.kind === "network";
  let title = "Request failed";
  let body: ReactNode = error.message;
  if (error.kind === "unauthenticated") {
    title = "API token needed";
    body = (
      <>
        Enter a reader or operator token in <a href={href("settings")}>Settings</a>.
      </>
    );
  } else if (error.kind === "forbidden") {
    title = "Operator token required";
    body = "This action changes state. Use the operator token in Settings.";
  } else if (error.kind === "conflict") {
    title = "Another run is active";
    body = "Another audit or scenario operation holds the run lock (HTTP 409). Wait for it to finish, then try again.";
  } else if (error.kind === "network") {
    title = "Backend unreachable";
    body = "The RevokRAG backend did not respond. This is an infrastructure problem, not a vulnerability.";
  } else if (infra) {
    title = "Infrastructure failure";
    body = `${error.message}. This is an infrastructure problem (backend, database or target unavailable), not a vulnerability.`;
  }
  return (
    <div className={`state ${infra ? "state-infra" : error.kind === "conflict" ? "state-conflict" : "state-error"}`} role="alert">
      <Icon name={infra ? "plug" : error.kind === "conflict" ? "lock" : "warn"} />
      <div>
        <strong>{title}</strong>
        <div>{body}</div>
        {onRetry && (
          <button className="btn btn-small" onClick={onRetry}>
            Retry
          </button>
        )}
      </div>
    </div>
  );
}

export function Partial({ children }: { children: ReactNode }) {
  return (
    <div className="state state-partial">
      <Icon name="info" /> {children}
    </div>
  );
}
