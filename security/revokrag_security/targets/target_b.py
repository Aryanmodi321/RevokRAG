from __future__ import annotations

from ..permissions import AuthorizationUnavailable
from ..types import DenialReason, QueryRequest
from .base import BaseTarget, Denied, RetrievalOutcome


class TargetB(BaseTarget):
    """B — Pre-filter: current authorized doc IDs from the authority, then search."""

    target_id = "target-b"
    strategy = "Current-authority pre-filter; fails closed on authz outage"

    def _retrieve(self, req: QueryRequest, qvec: list[float]) -> RetrievalOutcome:
        try:
            allowed = self._allowed_ids(req.user_id)
        except AuthorizationUnavailable:
            self._event("authorization_decision", decision="deny", decision_source="postgresql",
                        reason=DenialReason.AUTHZ_UNAVAILABLE)
            raise Denied(DenialReason.AUTHZ_UNAVAILABLE)
        self._event("authorization_decision", decision="allow" if allowed else "deny",
                    decision_source="postgresql", allowed_doc_count=len(allowed))
        if not allowed:
            raise Denied(DenialReason.NO_AUTHORIZED_DOCUMENTS)
        hits = self.deps.vector_store.search(qvec, req.top_k, document_ids=allowed,
                                             with_text=True, fetched_for=self.target_id)
        return RetrievalOutcome(list(dict.fromkeys(h.document_id for h in hits)), hits)
