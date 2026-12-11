import { useState } from "react";
import { useApi } from "../../hooks/useApi";
import { pipelineApi } from "../../services/pipeline";
import { ApiError } from "../../services/api";
import { Card } from "../../components/shared/Card";
import { Empty, ErrorPanel, Loading } from "../../components/shared/States";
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
        <p className="small">Built by the RevokRAG team as a test target, not a third-party system.</p>
        {profiles.error ? <ErrorPanel error={profiles.error} onRetry={profiles.reload} /> : !profiles.data ? <Loading /> : (
          <>
            {!profiles.data.registered && (
              <div className="state state-partial">
                Acme is not running. Start it with the launch script in the realtarget folder, then reload.
              </div>
            )}
            {acme && <TargetRow target={acme} />}
            <div className="profile-grid">
              {profiles.data.profiles.map((p) => (
                <ProfileCard key={p.profile} profile={p} registered={profiles.data!.registered} />
              ))}
            </div>
          </>
        )}
      </Card>
      <Card title="Reference targets A, B and C">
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
        {profile.active && <span className="pill pill-ok">Running</span>}
      </div>
      <dl className="kv kv-compact">
        <dt>Permission check</dt><dd>{profile.acl_mode === "metadata" ? "Copied into index metadata" : "Live per request"}</dd>
        <dt>Response cache</dt><dd>{profile.cache_mode}{profile.cache_revalidate ? ", revalidated" : ""}</dd>
        <dt>Outage fallback</dt><dd>{profile.authz_outage_fallback === "deny" ? "Deny, fails closed" : "Last known permissions"}</dd>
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
          <strong>{target.target_id === "acme" ? "acme" : `Target ${target.target_id}`}</strong>, {target.name}
          <div className="small">
            {target.adapter_type === "http" ? "HTTP adapter" : "In-process"}, {target.mode === "trace" ? "traces" : "black-box"}
          </div>
        </div>
        <div className="row gap">
          <span className={`health health-${status}`}>
                        {status === "unknown" ? "Not checked" : status}
          </span>
          <button className="btn btn-small" onClick={test} disabled={busy}>{busy ? "Testing" : "Test connection"}</button>
          <button className="btn btn-small btn-link" onClick={() => setShowCaps((v) => !v)} aria-expanded={showCaps}>Capabilities</button>
        </div>
      </div>
      {error && <ErrorPanel error={error} />}
      {health?.acl_sync && (
        <div className="small">
          ACL sync: {String((health.acl_sync as Record<string, unknown>).status ?? "unavailable")}
          {(health.acl_sync as Record<string, unknown>).disabled === true && " (disabled)"}
        </div>
      )}
      {showCaps && (
        <ul className="caps inline">
          {target.capabilities.map((c) => <li key={c} className="cap-on">{c}</li>)}
          {!target.capabilities.includes("fault") && target.target_id === "acme" && (
            <li className="cap-off">Outage fault: shown per run</li>
          )}
        </ul>
      )}
    </div>
  );
}
