import type { EvidenceStatus, Origin } from "../../types";

// Maps backend origins/statuses onto the four provenance labels the UI uses.
const LABELS: Record<string, { label: string; help: string }> = {
  auditor_measured: { label: "harness-observed", help: "Measured by the RevokRAG harness itself." },
  measured: { label: "harness-observed", help: "Measured by the backend timer or harness." },
  target_reported: { label: "target-reported", help: "Reported by the target or its adapter. Not independently verified." },
  adapter_reported: { label: "adapter-reported", help: "Reported by the RevokRAG adapter for this target." },
  auditor_derived: { label: "oracle-derived", help: "Derived by the auditor from its own scenario plan and canary detection." },
  oracle_verified: { label: "oracle-derived", help: "Checked against the independent permission oracle." },
  unavailable: { label: "unavailable", help: "Not observed. No value is filled in." },
};

export function ProvenanceTag({ origin }: { origin: Origin | EvidenceStatus | string | null | undefined }) {
  const meta = LABELS[origin ?? "unavailable"] ?? { label: String(origin), help: "" };
  return (
    <span className={`prov prov-${meta.label}`} title={meta.help}>
      {meta.label}
    </span>
  );
}

export function EvidenceValueView({ value, origin }: { value: unknown; origin: string | null | undefined }) {
  const unavailable = origin === "unavailable" || value === null || value === undefined;
  return (
    <span className="ev">
      <span className={unavailable ? "muted" : ""}>{unavailable ? "unavailable" : String(value)}</span>{" "}
      <ProvenanceTag origin={unavailable ? "unavailable" : origin} />
    </span>
  );
}
