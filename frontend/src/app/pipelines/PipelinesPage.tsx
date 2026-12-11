import { useState } from "react";
import { useApi } from "../../hooks/useApi";
import { pipelineApi } from "../../services/pipeline";
import { ApiError } from "../../services/api";
import { Card } from "../../components/shared/Card";
import { Empty, ErrorPanel, Loading } from "../../components/shared/States";
import { Icon } from "../../components/shared/Icon";
import type { AcmeProfile, Target, TargetHealth } from "../../types";
import { href } from "../../lib/router";
import { profileLabel } from "../../lib/format";

export function PipelinesPage() {
  const targets = useApi(pipelineApi.targets);
  const profiles = useApi(pipelineApi.acmeProfiles);
  const acme = targets.data?.find((t) => t.target_id === "acme");
  const reference = targets.data?.filter((t) => t.target_id !== "acme") ?? [];
  return (
    <div className="page">
      <header className="page-head">
        <h1>Pipeline connections</h1>
      </header>
      <Card title="Acme RAG pipeline">
        <p className="small">
          Acme is a LangChain + Chroma RAG application built by the RevokRAG team as an audit target. It is not a
          third-party system. It runs one deployment profile at a time.
        </p>
        {profiles.error ? <ErrorPanel error={profiles.error} onRetry={profiles.reload} /> : !profiles.data ? <Loading /> : (
          <>
            {!profiles.data.registered && (
              <div className="state state-partial">
                <Icon name="info" /> Acme is not registered with the backend. {profiles.data.switch_instructions}
              </div>
            )}
            {acme && <TargetRow target={acme} />}
            <div className="profile-grid">
              {profiles.data.profiles.map((p) => (
                <ProfileCard key={p.profile} profile={p} registered={profiles.data!.registered} />
              ))}
            </div>
            {profiles.data.registered && (
              <p className="small muted">To switch profile: {profiles.data.switch_instructions}</p>
            )}
          </>
        )}
      </Card>
      <Card title="Reference targets A, B and C">
        <p className="small">In-process reference pipelines that share the backend's PostgreSQL permission store.</p>
        {targets.error ? <ErrorPanel error={targets.error} onRetry={targets.reload} /> : !targets.data ? <Loading /> :
          reference.length === 0 ? <Empty>No reference targets registered.</Empty> : reference.map((t) => <TargetRow key={t.target_id} target={t} />)}
      </Card>
    </div>
  );
}

function ProfileCard({ profile, registered }: { profile: AcmeProfile; registered: boolean }) {
  return (
    <div className={`profile-card ${profile.active ? "profile-active" : ""}`}>
      <div className="row between">
        <strong>{profileLabel(profile.profile)}</strong>
        {profile.active ? <span className="pill pill-ok"><Icon name="check" size={12} /> Registered now</span> : <span className="pill pill-muted">Not registered</span>}
      </div>
      <p className="small">{profile.description}</p>
      <dl className="kv kv-compact">
        <dt>Permission check</dt><dd>{profile.acl_mode === "metadata" ? "Copied into index metadata" : "Live per request"}</dd>
        <dt>Response cache</dt><dd>{profile.cache_mode}{profile.cache_revalidate ? " (revalidated)" : ""}</dd>
        <dt>Outage fallback</dt><dd>{profile.authz_outage_fallback === "deny" ? "Deny (fail closed)" : "Last known permissions"}</dd>
      </dl>
      {profile.active && registered && (
        <a className="btn btn-small btn-primary" href={`${href("experiments")}?target=acme`}>Audit this profile</a>
      )}
    </div>
  );
}

function TargetRow({ target }: { target: Target }) {
  const [health, setHealth] = useState<TargetHealth | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [showCaps, setShowCaps] = useState(false);
  const test = async () => {
    setBusy(true);
    setError(null);
    try {
      setHealth(await pipelineApi.targetHealth(target.target_id));
    } catch (e) {
      setError(e as ApiError);
    } finally {
      setBusy(false);
    }
  };
  const status = health?.health ?? target.health;
  return (
    <div className="target-row">
      <div className="row between wrap gap">
        <div>
          <strong>{target.target_id === "acme" ? "acme" : `Target ${target.target_id}`}</strong> · {target.name}
          <div className="small muted">
            {target.adapter_type === "http" ? "HTTP adapter" : "Reference (in-process) adapter"} · {target.mode === "trace" ? "traces available" : "black-box"}
            {target.profile && ` · profile ${target.profile}`} · {target.authorization_strategy} · role: {target.expected_role}
          </div>
        </div>
        <div className="row gap">
          <span className={`health health-${status}`}>
            <Icon name={status === "healthy" ? "check" : status === "unhealthy" ? "plug" : "question"} size={12} />
            {status === "unknown" ? "Not checked" : status}
          </span>
          <button className="btn btn-small" onClick={test} disabled={busy}>{busy ? "Testing…" : "Test connection"}</button>
          <button className="btn btn-small btn-link" onClick={() => setShowCaps((v) => !v)} aria-expanded={showCaps}>Capabilities</button>
        </div>
      </div>
      {error && <ErrorPanel error={error} />}
      {health?.acl_sync && (
        <div className="small">
          ACL sync: {String((health.acl_sync as Record<string, unknown>).status ?? "unavailable")}
          {(health.acl_sync as Record<string, unknown>).disabled === true && " (disabled)"} · failures{" "}
          {String((health.acl_sync as Record<string, unknown>).failure_count ?? "unavailable")}
        </div>
      )}
      {showCaps && (
        <ul className="caps inline">
          {target.capabilities.map((c) => <li key={c} className="cap-on"><Icon name="check" size={12} /> {c}</li>)}
          {!target.capabilities.includes("fault") && target.target_id === "acme" && (
            <li className="cap-off muted">Outage fault: reported per run (shown on the run page)</li>
          )}
        </ul>
      )}
    </div>
  );
}
