import type { Evidence } from "../../types";

/**
 * Download a report built only from API responses. The backend sanitizes
 * results and evidence before serving them; this adds nothing else.
 */
export function ReportExport({ name, payload }: { name: string; payload: { run: unknown; results: unknown; events: Evidence[] } }) {
  const download = () => {
    const report = {
      generated_at: new Date().toISOString(),
      note: "Sanitized RevokRAG report: built only from backend API responses. Synthetic test data.",
      ...payload,
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${name}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <button className="btn btn-small" onClick={download}>
      Export sanitized report (JSON)
    </button>
  );
}
