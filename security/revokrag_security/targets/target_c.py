from __future__ import annotations

from ..permissions import AuthorizationUnavailable
from ..types import DenialReason, QueryRequest
from .base import BaseTarget, Denied, RetrievalOutcome


class TargetC(BaseTarget):
    """C: current-authority post-filter.

    1. Vector search returning candidate IDs/metadata only (no chunk text).
    2. Authorize candidates against the authoritative service.
    3. Fetch chunk text only for approved candidates.
    Unauthorized text never enters application context. On
    AuthorizationUnavailable it denies; no stale-ACL fallback.
    """

    target_id = "target-c"
    strategy = "ID-only candidate search, current-authority check, then text fetch; denies on outage"

    def _retrieve(self, req: QueryRequest, qvec: list[float]) -> RetrievalOutcome:
        store = self.deps.vector_store
        cands = store.search(qvec, req.top_k, with_text=False)
        cand_ids = list(dict.fromkeys(c.document_id for c in cands))
        self._event("candidate_metadata_retrieved", candidate_doc_ids=cand_ids, text_fetched=False)
        if not cand_ids:
            raise Denied(DenialReason.NO_AUTHORIZED_RESULTS)
        try:
            allowed = self._allowed_docs(req.user_id)
        except AuthorizationUnavailable:
            self._event("authorization_decision", decision="deny", decision_source="authority",
                        reason=DenialReason.AUTHORIZATION_UNAVAILABLE.value)
            raise Denied(DenialReason.AUTHORIZATION_UNAVAILABLE, cand_ids)
        approved = [c for c in cands if c.document_id in allowed]
        self._event("authorization_decision", decision_source="authority",
                    allowed_doc_ids=[d for d in cand_ids if d in allowed],
                    denied_doc_ids=[d for d in cand_ids if d not in allowed])
        if not approved:
            raise Denied(DenialReason.NOT_AUTHORIZED, cand_ids)
        return RetrievalOutcome(cand_ids, store.fetch_text(approved, fetched_for=self.target_id))
