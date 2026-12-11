import type { ExposureLevel } from "../../types";

export const EXPOSURE_HELP: Record<ExposureLevel, string> = {
  none: "No protected content was observed at any level.",
  L1: "L1: the protected document was retrieved as a candidate for the revoked user (seen in traces).",
  L2: "L2: the protected document reached the model's context (seen in traces).",
  L3: "L3: protected content appeared in the answer returned to the revoked user.",
};

const ORDER: ExposureLevel[] = ["none", "L1", "L2", "L3"];

export function ExposureIndicator({
  level,
  claimable,
  showHelp = false,
}: {
  level: ExposureLevel | null | undefined;
  claimable?: string[];
  showHelp?: boolean;
}) {
  if (level === null || level === undefined) {
    return (
      <span className="exposure exposure-null" title="The evidence could not support an exposure level">
        Exposure: unavailable
      </span>
    );
  }
  const idx = ORDER.indexOf(level);
  return (
    <span className="exposure-wrap">
      <span className={`exposure exposure-${level}`} title={EXPOSURE_HELP[level]} aria-label={`Exposure ${level}`}>
        <span className="exposure-steps" aria-hidden>
          {ORDER.slice(1).map((step, i) => {
            const observable = !claimable || claimable.includes(step);
            return (
              <span
                key={step}
                className={`exposure-step ${i < idx ? "on" : ""} ${observable ? "" : "unobservable"}`}
                title={observable ? step : `${step} cannot be observed in this mode`}
              />
            );
          })}
        </span>
        {level === "none" ? "No exposure" : level}
      </span>
      {showHelp && <span className="muted small">{EXPOSURE_HELP[level]}</span>}
    </span>
  );
}
