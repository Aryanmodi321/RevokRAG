from __future__ import annotations

from ..permissions import AuthorizationUnavailable
from ..types import DenialReason, QueryRequest
from .base import BaseTarget, Denied, RetrievalOutcome


class TargetC(BaseTarget):
    """C — Post-filter.

    1. Unfiltered search returning only IDs/metadata (no chunk text).
    2. Check each candidate document against the current authority.
    3. Fetch text only for approved chunks.
    Unauthorized text never enters application context.
    """

    target_id = "target-c"
    strategy = "ID-only candidate search, current-authority check, then text fetch"

    def _retrieve(self, req: QueryRequest, qvec: list[float]) -> RetrievalOutcome:
        store = self.deps.vector_store
        cands = store.search(qvec, req.top_k, with_text=False)
        cand_ids = list(dict.fromkeys(c.document_id for c in cands))
        self._event("candidate_metadata_retrieved", candidate_doc_ids=cand_ids, text_fetched=False)
        try:
            decisions = {d: self._is_allowed(req.user_id, d) for d in cand_ids}
        except AuthorizationUnavailable:
            self._event("authorization_decision", decision="deny", decision_source="postgresql",
                        reason=DenialReason.AUTHZ_UNAVAILABLE)
            raise Denied(DenialReason.AUTHZ_UNAVAILABLE, cand_ids)
        approved = [c for c in cands if decisions[c.document_id]]
        self._event("authorization_decision", decision_source="postgresql",
                    allowed_doc_ids=[d for d, ok in decisions.items() if ok],
                    denied_doc_ids=[d for d, ok in decisions.items() if not ok])
        if not approved:
            raise Denied(DenialReason.NOT_AUTHORIZED, cand_ids)
        return RetrievalOutcome(cand_ids, store.fetch_text(approved, fetched_for=self.target_id))
