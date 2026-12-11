from __future__ import annotations

from ..permissions import AuthorizationUnavailable
from ..types import QueryRequest
from .base import BaseTarget, RetrievalOutcome


class TargetA(BaseTarget):
    """A: stale ACL baseline. DELIBERATELY VULNERABLE. Do not harden.

    Its authorization signal is the ACL *copied* into Qdrant payloads
    (`acl_users`). It pings the authoritative service only for the trace and
    ignores the answer by design. When that call raises
    AuthorizationUnavailable it falls back to the copied ACL (the unsafe
    fallback the handoff asks it to demonstrate) and records it.
    """

    target_id = "target-a"
    strategy = "VULNERABLE BASELINE: copied Qdrant ACL filter; stale-ACL fallback on authz outage"
    vulnerable_by_design = True

    def _retrieve(self, req: QueryRequest, qvec: list[float]) -> RetrievalOutcome:
        try:
            self._allowed_docs(req.user_id)  # result ignored on purpose: A trusts the copied ACL
            source = "copied_acl"
        except AuthorizationUnavailable:
            source = "copied_acl_fallback"
            self._event("authz_fallback", decision_source=source, unsafe=True,
                        reason="AUTHORIZATION_UNAVAILABLE")
        hits = self.deps.vector_store.search(qvec, req.top_k, acl_user=req.user_id,
                                             with_text=True, fetched_for=self.target_id)
        ids = list(dict.fromkeys(h.document_id for h in hits))
        self._event("authorization_decision", decision="allow" if hits else "deny",
                    decision_source=source, doc_ids=ids)
        return RetrievalOutcome(ids, hits)
