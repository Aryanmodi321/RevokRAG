
const OPS: Record<string, string> = {
  prepare: "Prepare scenario",
  grant: "Grant access",
  revoke: "Revoke access",
  query: "Query",
  reset: "Reset",
  trace: "Traces",
  fault: "Fault injection",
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
    return <p>Capabilities unavailable.</p>;
  }
  const faults = coverage?.faults ?? [];
  return (
    <div>
      <ul className="caps">
        {Object.entries(OPS).map(([op, label]) => {
          const ok = ops[op] === true;
          return (
            <li key={op} className={ok ? "cap-on" : "cap-off"}>
              {label}: {ok ? "yes" : "no"}
            </li>
          );
        })}
        <li className={faults.includes("authz_outage") ? "cap-on" : "cap-off"}>
          Outage fault: {faults.includes("authz_outage") ? "yes" : "no, outage check unsupported"}
        </li>
      </ul>
      {claimable && (
        <p className="small">
          Levels: <strong>{claimable.join(", ") || "none"}</strong>
          {!claimable.includes("L1") && ", L1 and L2 cannot be observed without traces"}
        </p>
      )}
    </div>
  );
}
