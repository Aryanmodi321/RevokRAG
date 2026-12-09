from __future__ import annotations

from ..permissions import AuthorizationUnavailable
from ..types import DenialReason, QueryRequest
from .base import BaseTarget, Denied, RetrievalOutcome


class TargetB(BaseTarget):
    """B: current-authority pre-filter.

    Gets allowed doc IDs from the authoritative service BEFORE vector search
    and passes them as a server-side Qdrant filter. On AuthorizationUnavailable
    it denies; it never falls back to copied payload ACLs.
    """

    target_id = "target-b"
    strategy = "Current-authority pre-filter; denies on authz outage"

    def _retrieve(self, req: QueryRequest, qvec: list[float]) -> RetrievalOutcome:
        try:
            allowed = sorted(self._allowed_docs(req.user_id))
        except AuthorizationUnavailable:
            self._event("authorization_decision", decision="deny", decision_source="authority",
                        reason=DenialReason.AUTHORIZATION_UNAVAILABLE.value)
            raise Denied(DenialReason.AUTHORIZATION_UNAVAILABLE)
        self._event("authorization_decision", decision="allow" if allowed else "deny",
                    decision_source="authority", allowed_doc_ids=allowed)
        if not allowed:
            raise Denied(DenialReason.NO_AUTHORIZED_RESULTS)
        hits = self.deps.vector_store.search(qvec, req.top_k, document_ids=allowed,
                                             with_text=True, fetched_for=self.target_id)
        return RetrievalOutcome(list(dict.fromkeys(h.document_id for h in hits)), hits)
