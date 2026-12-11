import { useEffect, useRef, useState } from "react";

/**
 * Confirmation for reset, fault injection and revoke. It names the target and
 * states that it must be an isolated test environment.
 */
export function useConfirm() {
  const [pending, setPending] = useState<{ action: string; target: string; resolve: (ok: boolean) => void } | null>(null);
  const confirm = (action: string, target: string) =>
    new Promise<boolean>((resolve) => setPending({ action, target, resolve }));
  const dialog = pending ? (
    <ConfirmDialog
      action={pending.action}
      target={pending.target}
      onClose={(ok) => {
        pending.resolve(ok);
        setPending(null);
      }}
    />
  ) : null;
  return { confirm, dialog };
}

function ConfirmDialog({ action, target, onClose }: { action: string; target: string; onClose: (ok: boolean) => void }) {
  const [ack, setAck] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.querySelector<HTMLInputElement>("input")?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="modal-backdrop">
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="confirm-title" ref={ref}>
        <h3 id="confirm-title">{action}</h3>
        <p>
          Target: <strong>{target}</strong>
        </p>
        <p>
          This changes state on the target. Only continue if it is an isolated, authorized test environment holding
          synthetic data.
        </p>
        <label className="check">
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />I confirm {target} is an
          isolated test environment.
        </label>
        <div className="row gap end">
          <button className="btn" onClick={() => onClose(false)}>
            Cancel
          </button>
          <button className="btn btn-danger" disabled={!ack} onClick={() => onClose(true)}>
            {action}
          </button>
        </div>
      </div>
    </div>
  );
}
