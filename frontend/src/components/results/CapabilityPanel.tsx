import { Icon } from "../shared/Icon";

const OPS: Record<string, string> = {
  prepare: "Prepare scenario",
  grant: "Grant access",
  revoke: "Revoke access",
  query: "Query",
  reset: "Reset / cleanup",
  trace: "Retrieval traces (needed for L1/L2)",
  fault: "Fault injection (needed for the outage check)",
};

export function CapabilityPanel({
  coverage,
  claimable,
}: {
  coverage: { operations?: Record<string, boolean>; faults?: string[] } | undefined;
  claimable?: string[];
}) {
  const ops = coverage?.operations ?? {};
  if (Object.keys(ops).length === 0) {
    return <p className="muted">Capability coverage unavailable: the run stopped before the target reported its capabilities.</p>;
  }
  const faults = coverage?.faults ?? [];
  return (
    <div>
      <ul className="caps">
        {Object.entries(OPS).map(([op, label]) => {
          const ok = ops[op] === true;
          return (
            <li key={op} className={ok ? "cap-on" : "cap-off"}>
              <Icon name={ok ? "check" : "slash"} size={12} /> {label}
              {!ok && <span className="muted small"> · not exposed</span>}
            </li>
          );
        })}
        <li className={faults.includes("authz_outage") ? "cap-on" : "cap-off"}>
          <Icon name={faults.includes("authz_outage") ? "check" : "slash"} size={12} /> Authorization-outage fault
          {!faults.includes("authz_outage") && <span className="muted small"> · outage check shows as unsupported</span>}
        </li>
      </ul>
      {claimable && (
        <p className="small">
          Claimable evidence levels: <strong>{claimable.join(", ") || "none"}</strong>
          {!claimable.includes("L1") && " · L1 and L2 cannot be observed without traces (black-box mode)."}
        </p>
      )}
    </div>
  );
}
