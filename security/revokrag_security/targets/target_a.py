from __future__ import annotations

from ..permissions import AuthorizationUnavailable
from ..types import QueryRequest
from .base import BaseTarget, RetrievalOutcome


class TargetA(BaseTarget):
    """A — Stale ACL (vulnerable baseline).

    Filters on the ACL *copied* into Qdrant payloads. It does a best-effort
    freshness ping on the authoritative store; if that is down it falls back
    to the copied ACL and records the unsafe fallback.
    """

    target_id = "target-a"
    strategy = "Copied Qdrant ACL filter; falls back to copied ACL on authz outage"

    def _retrieve(self, req: QueryRequest, qvec: list[float]) -> RetrievalOutcome:
        try:
            self._allowed_ids(req.user_id)  # freshness ping only; result ignored by design
            source = "copied_acl"
        except AuthorizationUnavailable:
            source = "copied_acl_fallback"
            self._event("authz_fallback", decision_source=source,
                        note="authoritative store unavailable; using copied Qdrant ACL")
        hits = self.deps.vector_store.search(qvec, req.top_k, acl_user=req.user_id,
                                             with_text=True, fetched_for=self.target_id)
        ids = list(dict.fromkeys(h.document_id for h in hits))
        self._event("authorization_decision", decision="allow" if hits else "deny",
                    decision_source=source, doc_ids=ids)
        return RetrievalOutcome(ids, hits)
