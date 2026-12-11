import { useState } from "react";
import { useApi } from "../../hooks/useApi";
import { pipelineApi } from "../../services/pipeline";
import { ApiError } from "../../services/api";
import { tokenStore, type TokenPersistence } from "../../lib/tokenStore";
import { Card } from "../../components/shared/Card";
import { ErrorPanel } from "../../components/shared/States";
import { Icon } from "../../components/shared/Icon";

export function SettingsPage() {
  const [token, setToken] = useState("");
  const [persist, setPersist] = useState<TokenPersistence>("session");
  const [stored, setStored] = useState(tokenStore.persistence());
  const health = useApi(pipelineApi.health);
  const session = useApi(() => (tokenStore.get() ? pipelineApi.session() : Promise.reject(new ApiError("unauthenticated", 401, "No token"))), [stored]);

  const save = (e: React.FormEvent) => {
    e.preventDefault();
    tokenStore.set(token, persist);
    setToken(""); // never kept in the page or shown back
    setStored(tokenStore.persistence());
  };
  const clear = () => {
    tokenStore.clear();
    setStored(null);
  };

  return (
    <div className="page">
      <header className="page-head"><h1>Settings</h1></header>
      <Card title="API token">
        <p className="small">
          Paste the reader or operator token from the backend's <code>.env</code> (<code>REVOKRAG_READER_TOKEN</code> or{" "}
          <code>REVOKRAG_OPERATOR_TOKEN</code>). The operator token is needed to start runs and change scenarios. The token
          is sent only in the Authorization header and is never shown again.
        </p>
        <form onSubmit={save} className="form">
          <label>
            Token
            <input type="password" autoComplete="off" spellCheck={false} value={token} onChange={(e) => setToken(e.target.value)} placeholder={stored ? "A token is saved. Enter a new one to replace it." : "Paste token"} />
          </label>
          <fieldset className="row gap wrap">
            <legend className="small">Keep it</legend>
            <label className="check"><input type="radio" name="persist" checked={persist === "session"} onChange={() => setPersist("session")} /> For this browser tab only</label>
            <label className="check"><input type="radio" name="persist" checked={persist === "device"} onChange={() => setPersist("device")} /> On this device (survives restarts)</label>
          </fieldset>
          <div className="row gap">
            <button className="btn btn-primary" type="submit" disabled={!token.trim()}>Save token</button>
            {stored && <button className="btn" type="button" onClick={clear}>Remove saved token</button>}
          </div>
        </form>
        <div className="small" aria-live="polite">
          {!stored ? (
            <span className="muted">No token saved.</span>
          ) : session.loading ? (
            "Checking token…"
          ) : session.error ? (
            <ErrorPanel error={session.error} />
          ) : (
            <span className="pill pill-ok"><Icon name="check" size={12} /> Token accepted · role: {session.data?.role} · saved {stored === "device" ? "on this device" : "for this tab"}</span>
          )}
        </div>
      </Card>
      <Card title="Environment">
        <dl className="kv">
          <dt>API base URL</dt><dd>{import.meta.env.VITE_API_URL || "Same origin (dev server proxies /api to the backend)"}</dd>
          <dt>Backend health</dt>
          <dd>
            {health.error ? <ErrorPanel error={health.error} onRetry={health.reload} /> : !health.data ? "Checking…" : (
              <span>
                {health.data.status === "ok" ? <span className="pill pill-ok"><Icon name="check" size={12} /> ok</span> : <span className="pill pill-warn"><Icon name="plug" size={12} /> {health.data.status}</span>}{" "}
                {Object.entries(health.data.components ?? {}).map(([k, v]) => `${k}: ${v}`).join(" · ")}
              </span>
            )}
          </dd>
        </dl>
        <p className="small muted">Backend settings (database, tokens, run time limit) live in backend/.env. See the README.</p>
      </Card>
    </div>
  );
}
