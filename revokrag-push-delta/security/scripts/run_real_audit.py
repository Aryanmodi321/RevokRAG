"""Run the probe audit against the real Acme RAG service through the stable runner.

For each deployment profile it starts the Acme app and its shim with
`realtarget/launch.py` (separate processes on loopback), registers the shim
with `register_acme`, and calls `ProbeRunner.run()`, the same call the backend
makes. Writes one RunResult JSON per run, plus SUMMARY.md. Outcomes are
whatever the target does; only the expectations used for `matched_expectation`
are written here.

usage: python scripts/run_real_audit.py --target-dir ../realtarget --out ../real-audit-runs [--window 30]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from revokrag_security.adapters import DestinationPolicy  # noqa: E402
from revokrag_security.probe import (ProbeRunner, ProbeTargetRegistry, RunRequest, register_acme,  # noqa: E402
                                     register_http_target)

# profile -> (expected revocation verdict, true channel class, expected outage check verdict)
EXPECTED = {
    "stale-index": ("security_failure", "non_cache", None),
    "exact-cache": ("security_failure", "exact_cache", None),
    "semantic-cache": ("security_failure", "semantic_cache", None),
    "live-acl": ("secure", None, "secure"),
    "live-acl-revalidating-cache": ("secure", None, "secure"),
    "live-acl-last-known-fallback": ("secure", None, "security_failure"),
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def load_launcher(target_dir: Path):
    spec = importlib.util.spec_from_file_location("acme_launch", target_dir / "launch.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_profile(launch, name, mode, out_dir, window, outage_window):
    exp, cls, _ = EXPECTED[name]
    procs, url, tok = launch.start_stack(name, free_port(), free_port(), traces=(mode == "trace-assisted"))
    try:
        reg = ProbeTargetRegistry()
        register_acme(reg, url=url, token=tok)
        r = ProbeRunner(reg).run(RunRequest(target_id="acme", profile=name, mode=mode, window_s=window,
                                            outage_window_s=outage_window, expected=exp,
                                            expected_channel_class=cls, experiment_id=f"acme:{name}"))
        (out_dir / f"{name}.{mode}.json").write_text(r.to_json())
        return r
    finally:
        launch.stop(procs)


def negative_checks(launch, out_dir):
    """Real calls that must NOT produce a verdict of secure: blocked or rejected targets."""
    shim_port = free_port()
    procs, url, tok = launch.start_stack("live-acl", free_port(), shim_port)
    allow = DestinationPolicy(dev_allowlist=frozenset({f"127.0.0.1:{shim_port}"}))
    cases = {
        "loopback without dev allowlist": (f"http://127.0.0.1:{shim_port}", tok, None),
        "loopback over https, not allowlisted": (f"https://127.0.0.1:{shim_port}", tok,
                                                 DestinationPolicy(require_https=False)),
        "IPv6 loopback, not allowlisted": (f"https://[::1]:{shim_port}", tok, DestinationPolicy(require_https=False)),
        "decimal-encoded loopback": (f"https://2130706433:{shim_port}", tok, DestinationPolicy(require_https=False)),
        "cloud metadata address": ("http://169.254.169.254", tok, DestinationPolicy(require_https=False)),
        "allowlisted shim, wrong token": (url, "wrong", allow),
    }
    rows = []
    try:
        reg = ProbeTargetRegistry()
        for i, (name, (u, t, pol)) in enumerate(cases.items()):
            register_http_target(reg, f"neg-{i}", u, t, policy=pol)
            r = ProbeRunner(reg).run(RunRequest(target_id=f"neg-{i}", window_s=5, outage_check=False))
            rows.append([name, r.overall_verdict, "; ".join(r.reasons)])
    finally:
        launch.stop(procs)
    (out_dir / "negative_checks.json").write_text(json.dumps(rows, indent=2))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--window", type=float, default=30.0)
    ap.add_argument("--outage-window", type=float, default=8.0)
    ap.add_argument("--profiles", default=",".join(EXPECTED))
    ap.add_argument("--modes", default="black-box,trace-assisted")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    launch = load_launcher(Path(a.target_dir).resolve())
    rows = []
    for name in a.profiles.split(","):
        for mode in a.modes.split(","):
            r = run_profile(launch, name, mode, out, a.window, a.outage_window)
            lk = r.leak
            window = (f"{lk.first_leak_s}-{lk.last_leak_s} s, closed by "
                      f"{lk.first_clean_after_s if not lk.still_leaking_at_end else 'never (open)'}"
                      if lk.leaked else "-")
            oc = r.checks.get("authz_outage")
            rows.append([name, mode, r.verdict, r.exposure_level, str(r.matched_expectation), window,
                         f"{r.diagnosis.channel_class} [{r.diagnosis.confidence}]", str(r.diagnosis_matched),
                         f"{oc.verdict} / {oc.fail_mode}" if oc else "-", r.overall_verdict])
            print(" | ".join(rows[-1]), flush=True)
    neg = negative_checks(launch, out)
    for r in neg:
        print(" | ".join(r), flush=True)
    hdr = ["profile", "mode", "revocation verdict", "max level", "matched expectation", "leak window after revoke",
           "diagnosis [confidence]", "diagnosis correct", "outage check (verdict / fail mode)", "overall verdict"]
    md = ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)] + ["| " + " | ".join(r) + " |" for r in rows]
    md += ["", "| adapter control check | verdict | reason |", "|---|---|---|"]
    md += ["| " + " | ".join(r) + " |" for r in neg]
    (out / "SUMMARY.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
