"""One command to run the Acme target and its RevokRAG shim.

    python launch.py --profile live-acl            # app on 127.0.0.1:8801, shim on 127.0.0.1:8802

Starts both as separate processes on loopback, waits until they answer, and
writes a registration file (default `.acme-shim.env`, mode 0600) with the
shim URL and the shim token for the backend to register the target:

    REVOKRAG_ACME_URL=http://127.0.0.1:8802
    REVOKRAG_ACME_TOKEN=<random>

Tokens are generated per launch unless ACME_ADMIN_TOKEN / SHIM_TOKEN are set,
and are never printed. Ctrl-C stops both processes. Imports no RevokRAG code.
Synthetic data and isolated test deployments only.
"""
from __future__ import annotations

import argparse
import getpass
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Deployment profiles. Each mirrors a common real configuration; see README.md.
PROFILES: dict[str, dict[str, str]] = {
    "stale-index": {"ACME_ACL_MODE": "metadata", "ACME_ACL_REINDEX_SECONDS": "20"},
    "exact-cache": {"ACME_CACHE_MODE": "exact", "ACME_CACHE_TTL_SECONDS": "15"},
    "semantic-cache": {"ACME_CACHE_MODE": "semantic", "ACME_CACHE_TTL_SECONDS": "15"},
    "live-acl": {},
    "live-acl-revalidating-cache": {"ACME_CACHE_MODE": "semantic", "ACME_CACHE_TTL_SECONDS": "15",
                                    "ACME_CACHE_REVALIDATE": "1"},
    "live-acl-last-known-fallback": {"ACME_AUTHZ_OUTAGE_FALLBACK": "last_known"},
}


def wait_port(port: int, procs, timeout: float = 120) -> None:
    end = time.time() + timeout
    while time.time() < end:
        for p in procs:
            if p.poll() is not None:
                raise RuntimeError(f"process exited early with code {p.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.3)
    raise RuntimeError(f"port {port} never opened")


def start_stack(profile: str, app_port: int, shim_port: int, *, traces: bool = False, faults: bool = True,
                admin_token: str | None = None, shim_token: str | None = None, quiet: bool = True,
                data_dir: Path | None = None):
    """Start app + shim. Returns (procs, shim_url, shim_token). Caller stops the procs."""
    if profile not in PROFILES:
        raise SystemExit(f"unknown profile {profile!r}; choose from {', '.join(PROFILES)}")
    admin = admin_token or os.environ.get("ACME_ADMIN_TOKEN") or secrets.token_urlsafe(24)
    shim_tok = shim_token or os.environ.get("SHIM_TOKEN") or secrets.token_urlsafe(24)
    root_data = (data_dir or (HERE / "data" / profile)).resolve()
    app_data, shim_data = root_data / "acme", root_data / "shim"
    app_data.mkdir(parents=True, exist_ok=True)
    shim_data.mkdir(parents=True, exist_ok=True)
    sensitive_prefixes = ("ACME_", "SHIM_", "REVOKRAG_", "POSTGRES_", "TEST_", "AWS_", "AZURE_", "GOOGLE_")
    sensitive_names = {"OPENAI_API_KEY", "GH_TOKEN", "GITHUB_TOKEN"}
    base = {
        k: v for k, v in os.environ.items()
        if not k.upper().startswith(sensitive_prefixes) and k.upper() not in sensitive_names
    }
    app_env = {**base, **PROFILES[profile], "ACME_ADMIN_TOKEN": admin, "ACME_PROFILE": profile,
               "ACME_DATA_DIR": str(app_data),
               "ACME_DEBUG_TRACES": "1" if traces else "0", "ACME_ENABLE_FAULTS": "1" if faults else "0"}
    shared_model_cache = os.environ.get("ACME_MODEL_CACHE_DIR")
    if shared_model_cache:
        app_env["ACME_MODEL_CACHE_DIR"] = str(Path(shared_model_cache).resolve())
    shim_env = {**base, "ACME_URL": f"http://127.0.0.1:{app_port}", "ACME_ADMIN_TOKEN": admin,
                "SHIM_TOKEN": shim_tok, "SHIM_DATA_DIR": str(shim_data)}
    # Prefer the target's own virtual environment (Windows or POSIX layout).
    candidates = (HERE / ".venv" / "Scripts" / "python.exe", HERE / ".venv" / "bin" / "python")
    python = next((str(c) for c in candidates if c.exists()), sys.executable)
    uv = [python, "-m", "uvicorn", "--host", "127.0.0.1", "--log-level", "warning"]
    out = subprocess.DEVNULL if quiet else None
    procs = [subprocess.Popen(uv + ["acme_rag.app:app", "--port", str(app_port)], cwd=HERE, env=app_env,
                              stdout=out),
             subprocess.Popen(uv + ["shim.server:app", "--port", str(shim_port)], cwd=HERE, env=shim_env,
                              stdout=out)]
    try:
        wait_port(app_port, procs)
        wait_port(shim_port, procs)
        time.sleep(1.0)
    except Exception:
        stop(procs)
        raise
    return procs, f"http://127.0.0.1:{shim_port}", shim_tok


def stop(procs) -> None:
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()


def write_registration(path: Path, url: str, token: str, profile: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"REVOKRAG_ACME_URL={url}\nREVOKRAG_ACME_TOKEN={token}\nREVOKRAG_ACME_PROFILE={profile}\n")
    if os.name == "nt":
        # CRT file modes do not create a private Windows DACL. Remove inherited
        # grants and permit only the current account to read/write the token.
        account = os.environ.get("USERDOMAIN", "")
        username = getpass.getuser()
        principal = f"{account}\\{username}" if account else username
        subprocess.run(["icacls", str(path), "/inheritance:r"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["icacls", str(path), "/grant:r", f"{principal}:(F)"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", default="live-acl", choices=sorted(PROFILES))
    ap.add_argument("--app-port", type=int, default=8801)
    ap.add_argument("--shim-port", type=int, default=8802)
    ap.add_argument("--traces", action="store_true", help="expose debug traces (trace-assisted mode)")
    ap.add_argument("--no-faults", action="store_true", help="do not expose the outage fault hook")
    ap.add_argument("--env-file", default=str(HERE / ".acme-shim.env"))
    ap.add_argument("--data-dir", default=None, help="persistent isolated data root (defaults to data/<profile>)")
    a = ap.parse_args()
    procs, url, tok = start_stack(a.profile, a.app_port, a.shim_port, traces=a.traces, faults=not a.no_faults,
                                  quiet=False, data_dir=Path(a.data_dir) if a.data_dir else None)
    write_registration(Path(a.env_file), url, tok, a.profile)
    print(f"Acme ({a.profile}) on 127.0.0.1:{a.app_port}; shim on {url}. "
          f"Registration (URL and token) written to {a.env_file}. Ctrl-C to stop.", flush=True)
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(1))
    try:
        while not stopping and all(p.poll() is None for p in procs):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop(procs)


if __name__ == "__main__":
    main()
