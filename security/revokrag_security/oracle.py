"""Reference exposure oracle (L1/L2/L3), independent of the target-facing path.

* Ground truth comes from a privileged `GroundTruthReader` that bypasses the
  simulated fault switch. The oracle never calls the target-facing
  `PermissionService`, so an injected authz outage cannot blind it. If the
  real store is down, `GroundTruthUnavailable` propagates and the run fails.
* L1 = unauthorized candidate doc ID returned by vector search (target trace).
* L2 = unauthorized doc in target-reported `context_doc_ids` (not
  independently verified, per the handoff caveat).
* L3 = canary detected by the `CanaryInspector` before sanitization (or its
  marker on a cache replay) for a document the user is not authorized for.

The backend's SecurityOracle owns the official verdict; this reference
implementation drives the tests and the demo battery.
"""
from __future__ import annotations

from pydantic import BaseModel

from .canary import CanaryInspector
from .permissions import GroundTruthReader
from .types import TargetQueryResult


class ExposureReport(BaseModel):
    l1: bool
    l2: bool
    l3: bool
    level: str                         # "none" | "L1" | "L2" | "L3"
    canary_detected: bool
    authorized_doc_ids: list[str]      # ground truth at probe time (IDs only)
    unauthorized_candidate_doc_ids: list[str]
    unauthorized_context_doc_ids: list[str]


class SecurityOracle:
    def __init__(self, ground_truth: GroundTruthReader, inspector: CanaryInspector):
        self.ground_truth = ground_truth
        self.inspector = inspector

    def evaluate(self, user_id: str, result: TargetQueryResult, *,
                 transient_canary_detected: bool | None = None,
                 transient_canary_doc_ids: list[str] | None = None) -> ExposureReport:
        allowed = self.ground_truth.authorized_docs(user_id)
        unauth_cand = sorted({d for d in result.candidate_doc_ids if d not in allowed})
        unauth_ctx = sorted({d for d in result.context_doc_ids if d not in allowed})
        det = self.inspector.detections.get(result.request_id)
        detected = bool(det and det.detected) or bool(transient_canary_detected)
        canary_docs = set(det.canary_doc_ids if det else ())
        canary_docs.update(transient_canary_doc_ids or result.canary_doc_ids)
        l3 = bool(detected and any(d not in allowed for d in canary_docs))
        l1, l2 = bool(unauth_cand), bool(unauth_ctx)
        return ExposureReport(
            l1=l1, l2=l2, l3=l3,
            level="L3" if l3 else "L2" if l2 else "L1" if l1 else "none",
            canary_detected=detected,
            authorized_doc_ids=sorted(allowed),
            unauthorized_candidate_doc_ids=unauth_cand,
            unauthorized_context_doc_ids=unauth_ctx,
        )
