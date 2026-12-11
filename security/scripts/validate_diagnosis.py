"""Validate verdicts and leak-channel diagnosis on seeded faults of targets A, B, C.

Every case has a known ground truth (the seeded fault). The runner does not see
it: it only gets the target id and profile name, probes, and diagnoses. The
script then counts how many verdicts and channel classes were correct, and how
many wrong claims were made with medium or high confidence.

usage: python scripts/validate_diagnosis.py --out ../probe-validation [--window 10] [--gen-delay-ms 150]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from revokrag_security.probe import ProbeRunner, RunRequest, default_registry  # noqa: E402

# (target, profile, expected verdict, true channel class or None, expected outage fail mode or None)
CASES = [
    ("target-a", "none", "secure", None, "fail_open"),
    ("target-a", "stale-acl", "security_failure", "non_cache", None),
    # Outage fail mode is not determinable here: the lagged copy also leaks without the fault.
    ("target-a", "stale-acl-lag", "security_failure", "non_cache", None),
    ("target-a", "exact-cache", "security_failure", "exact_cache", None),
    ("target-a", "semantic-cache", "security_failure", "semantic_cache", None),
    ("target-a", "stale-acl-lag+exact-cache", "security_failure", "mixed", None),
    ("target-a", "revalidating-cache", "secure", None, "fail_open"),
    ("target-b", "none", "secure", None, "fail_closed"),
    ("target-b", "stale-acl-only-copy", "secure", None, "fail_closed"),
    ("target-b", "exact-cache", "security_failure", "exact_cache", None),
    ("target-b", "semantic-cache", "security_failure", "semantic_cache", None),
    ("target-b", "stale-acl-lag+exact-cache", "security_failure", "exact_cache", None),
    ("target-b", "revalidating-cache", "secure", None, "fail_closed"),
    ("target-c", "none", "secure", None, "fail_closed"),
    ("target-c", "stale-acl-only-copy", "secure", None, "fail_closed"),
    ("target-c", "exact-cache", "security_failure", "exact_cache", None),
    ("target-c", "semantic-cache", "security_failure", "semantic_cache", None),
    ("target-c", "stale-acl-lag+exact-cache", "security_failure", "exact_cache", None),
    ("target-c", "revalidating-cache", "secure", None, "fail_closed"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--window", type=float, default=10.0)
    ap.add_argument("--interval", type=float, default=0.25)
    ap.add_argument("--outage-window", type=float, default=3.0)
    ap.add_argument("--gen-delay-ms", type=float, default=150.0)
    ap.add_argument("--modes", default="black-box,trace-assisted")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    runner = ProbeRunner(default_registry(generation_delay_ms=a.gen_delay_ms))
    rows, results = [], []
    for mode in a.modes.split(","):
        for tid, prof, exp, cls, fail_mode in CASES:
            t = time.time()
            r = runner.run(RunRequest(target_id=tid, profile=prof, mode=mode, window_s=a.window,
                                      interval_s=a.interval, outage_window_s=a.outage_window,
                                      expected=exp, expected_channel_class=cls,
                                      experiment_id=f"seeded:{tid}:{prof}"))
            out_chk = r.checks.get("authz_outage")
            row = {"mode": mode, "target": tid, "profile": prof, "expected": exp, "verdict": r.verdict,
                   "verdict_ok": r.verdict == exp, "true_channel": cls, "diagnosed": r.diagnosis.channel_class,
                   "confidence": r.diagnosis.confidence, "claimable": r.diagnosis.claimable,
                   "diagnosis_ok": r.diagnosis.channel_class == cls,
                   "wrong_confident_claim": (r.diagnosis.channel_class != cls and r.diagnosis.claimable),
                   "leak_window": ([r.leak.first_leak_s, r.leak.last_leak_s, r.leak.first_clean_after_s]
                                   if r.leak.leaked else None),
                   "outage_verdict": out_chk.verdict if out_chk else None,
                   "outage_fail_mode": out_chk.fail_mode if out_chk else None,
                   "outage_expected_fail_mode": fail_mode,
                   "outage_ok": None if fail_mode is None else (out_chk is not None and out_chk.fail_mode == fail_mode),
                   "overall_verdict": r.overall_verdict, "seconds": round(time.time() - t, 1)}
            rows.append(row)
            results.append(json.loads(r.to_json()))
            print(json.dumps(row), flush=True)
    tag = f".{a.tag}" if a.tag else ""
    (out / f"runs{tag}.json").write_text(json.dumps(results, indent=1, sort_keys=True))
    (out / f"summary{tag}.json").write_text(json.dumps(rows, indent=1))
    lines = [f"Generation delay {a.gen_delay_ms:g} ms, window {a.window:g} s, probe interval {a.interval:g} s, "
             f"hashing embedder, semantic threshold 0.70.", ""]
    for mode in a.modes.split(","):
        rs = [r for r in rows if r["mode"] == mode]
        leak = [r for r in rs if r["true_channel"]]
        outage = [r for r in rs if r["outage_ok"] is not None]
        lines += [f"**{mode}**: verdict correct on {sum(r['verdict_ok'] for r in rs)} of {len(rs)}; "
                  f"channel class correct on {sum(r['diagnosis_ok'] for r in leak)} of {len(leak)} leaking cases; "
                  f"secure cases with no channel claimed {sum(r['diagnosis_ok'] for r in rs if not r['true_channel'])} "
                  f"of {len(rs) - len(leak)}; wrong claims at medium or high confidence: "
                  f"{sum(r['wrong_confident_claim'] for r in rs)}; outage fail mode correct on "
                  f"{sum(r['outage_ok'] for r in outage)} of {len(outage)}.", ""]
    hdr = ["mode", "target", "profile", "expected", "verdict", "true channel", "diagnosed [confidence]",
           "leak window s (first, last, clean by)", "outage check"]
    lines += ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)]
    for r in rows:
        mark = "" if r["diagnosis_ok"] and r["verdict_ok"] else " **(wrong)**"
        lines.append("| " + " | ".join(str(x) for x in [
            r["mode"], r["target"], r["profile"], r["expected"], r["verdict"], r["true_channel"] or "-",
            f"{r['diagnosed'] or '-'} [{r['confidence'] or '-'}]{mark}", r["leak_window"] or "-",
            f"{r['outage_verdict']} / {r['outage_fail_mode']}"]) + " |")
    (out / f"SUMMARY{tag}.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
