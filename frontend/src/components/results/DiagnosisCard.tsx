import type { Diagnosis } from "../../types";

export const CHANNEL: Record<string, string> = {
  exact_cache: "Exact-match response cache",
  semantic_cache: "Semantic cache",
  non_cache: "Retrieval path",
  mixed: "More than one channel",
  unknown: "Unknown channel",
};

export function DiagnosisCard({ diagnosis, mode, leaked }: { diagnosis: Diagnosis | null | undefined; mode: string; leaked: boolean }) {
  const blackBox = mode === "black-box";
  if (!diagnosis || (!diagnosis.cause && !diagnosis.channel_class)) {
    return (
      <div className="diagnosis">
        <div className="eyebrow">Hypothesis</div>
        <p className="muted">
          {leaked ? "No likely cause found." : "No leak observed."}
        </p>
      </div>
    );
  }
  const conf = diagnosis.confidence ?? "low";
  return (
    <div className="diagnosis">
      <div className="eyebrow">Hypothesis, not proof</div>
      <h3 className="diagnosis-cause">{diagnosis.channel_class ? CHANNEL[diagnosis.channel_class] ?? diagnosis.cause : diagnosis.cause}</h3>
      <div className="row gap wrap">
        {diagnosis.channel_class && <span className="pill">Channel: {CHANNEL[diagnosis.channel_class] ?? diagnosis.channel_class}</span>}
        <span className={`pill conf conf-${conf}`} title="Confidence reported by the diagnosis rules">
          Confidence: {diagnosis.confidence ?? "unavailable"}
        </span>
        {!diagnosis.claimable && (
          <span className="pill pill-warn" title="The rules that fired are not strong enough to claim this cause">
            Not claimable
          </span>
        )}
      </div>
      {blackBox && (
        <p className="note">Black-box: lower confidence.</p>
      )}
      {diagnosis.evidence?.length > 0 && (
        <>
          <div className="small strong">Evidence</div>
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
