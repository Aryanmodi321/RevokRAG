import type { Diagnosis } from "../../types";
import { Icon } from "../shared/Icon";

const CHANNEL: Record<string, string> = {
  exact_cache: "Exact-match response cache",
  semantic_cache: "Semantic (similar-question) cache",
  non_cache: "Retrieval path (stale index or copied ACL)",
  mixed: "More than one channel",
  unknown: "Unknown channel",
};

export function DiagnosisCard({ diagnosis, mode, leaked }: { diagnosis: Diagnosis | null | undefined; mode: string; leaked: boolean }) {
  const blackBox = mode === "black-box";
  if (!diagnosis || (!diagnosis.cause && !diagnosis.channel_class)) {
    return (
      <div className="diagnosis">
        <div className="eyebrow">Diagnosis · hypothesis</div>
        <p className="muted">
          {leaked ? "No likely cause could be derived from the evidence." : "No leak was observed, so there is nothing to diagnose."}
        </p>
      </div>
    );
  }
  const conf = diagnosis.confidence ?? "low";
  return (
    <div className="diagnosis">
      <div className="eyebrow">Diagnosis · hypothesis, not proof</div>
      <h3 className="diagnosis-cause">{diagnosis.cause ?? CHANNEL[diagnosis.channel_class ?? "unknown"]}</h3>
      <div className="row gap wrap">
        {diagnosis.channel_class && <span className="pill">Channel: {CHANNEL[diagnosis.channel_class] ?? diagnosis.channel_class}</span>}
        <span className={`pill conf conf-${conf}`} title="Confidence reported by the diagnosis rules">
          Confidence: {diagnosis.confidence ?? "unavailable"}
        </span>
        {!diagnosis.claimable && (
          <span className="pill pill-warn" title="The rules that fired are not strong enough to claim this cause">
            <Icon name="warn" size={12} /> Not claimable
          </span>
        )}
      </div>
      {blackBox && (
        <p className="note">
          <Icon name="info" size={12} /> Black-box mode: no traces were used, so the cause is inferred from timing and
          answers only. Treat it as lower confidence.
        </p>
      )}
      {diagnosis.evidence?.length > 0 && (
        <>
          <div className="small strong">Supporting evidence</div>
          <ul className="evidence-list">
            {diagnosis.evidence.map((rule, i) => (
              <li key={i}>{rule}</li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
