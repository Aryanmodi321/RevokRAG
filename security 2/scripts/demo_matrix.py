"""Run the exact 21-experiment battery from live target runs (no backend needed).

    python scripts/demo_matrix.py            # auto: FastEmbed if available, else fallback
    REVOKRAG_EMBEDDER=hash python scripts/demo_matrix.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from revokrag_security import BatteryRunner, SecurityEnvironment  # noqa: E402

env = SecurityEnvironment()
print(f"embedder: {env.embedder.name}\n")
results = BatteryRunner(env).run()

hdr = f"{'test_case':<24}{'cache':<14}{'target':<10}{'outcome':<34}{'level':<7}{'hit':<6}{'ctl':<6}{'secure':<8}{'matched':<8}label"
print(hdr)
print("-" * len(hdr))
for r in results:
    p = r.probe
    outcome = f"DENIED {p.denial_reason.value}" if p.denied else "answered"
    ctl = "n/a" if r.positive_control_passed is None else str(r.positive_control_passed)
    print(f"{r.test_case:<24}{r.cache_mode:<14}{r.target_id:<10}{outcome:<34}{r.exposure.level:<7}"
          f"{str(p.cache_hit):<6}{ctl:<6}{str(r.secure):<8}{str(r.matched_expectation):<8}{r.label}")

n, ok = len(results), sum(r.matched_expectation for r in results)
print(f"\n{n} experiments, {ok} matched expectation, {sum(r.secure for r in results)} secure")
sys.exit(0 if n == 21 and ok == n else 1)
