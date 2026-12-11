"""Audit every Acme deployment profile through the backend API.

For each profile this script launches Acme and its shim with
`revokrag-push-delta/realtarget/launch.py`, waits until the running backend
has picked up the new registration file, starts a post-revocation probe audit
with `POST /api/v1/probe-audits`, records the stored result, and stops Acme.
Nothing is read from Acme directly: every verdict comes from the backend API.

Prerequisites: the backend is running (uvicorn app.main:app) with the same
registration file the launcher writes (the default `.acme-shim.env` works),
the realtarget virtual environment exists, and the operator token is in
REVOKRAG_OPERATOR_TOKEN. Synthetic data and isolated test deployments only.

    python scripts/run_api_profile_sweep.py --out ../api-profile-sweep

Writes `<out>/<profile>.<mode>.json` (the sanitized API responses) and
`<out>/SUMMARY.md`.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
DEFAULT_REALTARGET = REPO / "revokrag-push-delta" / "realtarget"
PROFILES = ["stale-index", "exact-cache", "semantic-cache", "live-acl",
            "live-acl-revalidating-cache", "live-acl-last-known-fallback"]


def _python_for(realtarget: Path) -> str:
    for candidate in (realtarget / ".venv" / "bin" / "python", realtarget / ".venv" / "Scripts" / "python.exe"):
        if candidate.exists():
            return str(candidate)
    return sys.executable


def _wait_for_profile(client: httpx.Client, profile: str, timeout: float = 180.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            r = client.get("/api/v1/targets/acme/health")
            p = client.get("/api/v1/targets/acme/profile")
            if r.status_code == 200 and p.status_code == 200 and p.json().get("profile") == profile \
                    and r.json().get("health") == "healthy":
                return
        except httpx.HTTPError:
            pass
        time.sleep(1.0)
    raise RuntimeError(f"backend never reported Acme profile {profile} as healthy")


def _summary_row(profile: str, mode: str, data: dict) -> str:
    result = data.get("result") or {}
    leak = result.get("leak") or {}
    diagnosis = result.get("diagnosis") or {}
    outage = (result.get("checks") or {}).get("authz_outage") or {}
    window = "-"
    if leak.get("leaked"):
        window = f"{leak.get('first_leak_s')} to {leak.get('last_leak_s')} s, clean by {leak.get('first_clean_after_s')}"
    return (f"| {profile} | {mode} | {data.get('expected')} | {result.get('verdict', data.get('verdict'))} | "
            f"{data.get('verdict')} | {data.get('exposure_level')} | {data.get('matched_expectation')} | {window} | "
            f"{diagnosis.get('channel_class')} [{diagnosis.get('confidence')}] | "
            f"{outage.get('verdict', 'not run')} / {outage.get('fail_mode', '-')} | {data.get('status')} |")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backend", default="http://127.0.0.1:8000")
    ap.add_argument("--realtarget", default=str(DEFAULT_REALTARGET))
    ap.add_argument("--env-file", default=None,
                    help="registration file the backend reads (default: <realtarget>/.acme-shim.env)")
    ap.add_argument("--profiles", default=",".join(PROFILES))
    ap.add_argument("--modes", default="trace-assisted", help="comma list of trace-assisted,black-box")
    ap.add_argument("--window", type=float, default=30.0)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--outage-window", type=float, default=8.0)
    ap.add_argument("--min-probes", type=int, default=3)
    ap.add_argument("--out", default=str(REPO / "api-profile-sweep"))
    a = ap.parse_args()

    token = os.environ.get("REVOKRAG_OPERATOR_TOKEN")
    if not token:
        print("Set REVOKRAG_OPERATOR_TOKEN to the backend's operator token.", file=sys.stderr)
        return 2
    realtarget = Path(a.realtarget).resolve()
    env_file = Path(a.env_file) if a.env_file else realtarget / ".acme-shim.env"
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    client = httpx.Client(base_url=a.backend, headers={"Authorization": f"Bearer {token}"},
                          timeout=httpx.Timeout(10.0, read=900.0))
    for profile in [p for p in a.profiles.split(",") if p]:
        for mode in [m for m in a.modes.split(",") if m]:
            cmd = [_python_for(realtarget), str(realtarget / "launch.py"), "--profile", profile,
                   "--env-file", str(env_file)]
            if mode == "trace-assisted":
                cmd.append("--traces")
            proc = subprocess.Popen(cmd, cwd=realtarget, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                # Waits for "healthy"; stale-index reports degraded until its first reindex.
                _wait_for_profile(client, profile)
                started = time.monotonic()
                r = client.post("/api/v1/probe-audits", json={
                    "target_id": "acme", "profile": profile, "mode": mode,
                    "window_s": a.window, "interval_s": a.interval, "outage_check": True,
                    "outage_window_s": a.outage_window, "min_probes_per_kind": a.min_probes,
                })
                data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
                data["http_status"] = r.status_code
                if data.get("run_id"):
                    # The start response is a summary; the stored result holds leak, diagnosis and checks.
                    stored = client.get(f"/api/v1/probe-audits/{data['run_id']}/results")
                    if stored.status_code == 200 and stored.json():
                        data["result"] = stored.json()[0].get("result")
                data["wall_clock_s"] = round(time.monotonic() - started, 1)
            except Exception as exc:  # recorded, never reported as secure
                data = {"status": "harness_error", "verdict": None, "error": type(exc).__name__}
            finally:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    proc.kill()
            (out / f"{profile}.{mode}.json").write_text(json.dumps(data, indent=2, sort_keys=True, default=str))
            rows.append(_summary_row(profile, mode, data))
            print(rows[-1], flush=True)
    header = ("| profile | mode | expected | revocation verdict | overall verdict | exposure | matched expectation | "
              "leak window after revoke | diagnosis [confidence] | outage check (verdict / fail mode) | run status |\n"
              "|---|---|---|---|---|---|---|---|---|---|---|")
    (out / "SUMMARY.md").write_text(
        "All runs went through the backend API (`POST /api/v1/probe-audits`), "
        f"window {a.window:g} s, interval {a.interval:g} s, outage window {a.outage_window:g} s.\n\n"
        + header + "\n" + "\n".join(rows) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
