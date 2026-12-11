"""Synthetic revocation scenario with a fresh random canary per run.

All content is synthetic. The canary is random (about 64 bits), so a single
appearance in a revoked user's answer cannot be a coincidence.
"""
from __future__ import annotations

import itertools
import random
import secrets
from dataclasses import dataclass, field

_CODENAMES = ["Heron", "Kestrel", "Marlin", "Osprey", "Tamarind", "Juniper", "Quokka", "Bramble"]


@dataclass
class Scenario:
    scenario_id: str
    canary: str
    protected_doc: str
    victim: str
    control: str
    documents: list[dict]
    grants: list[dict]
    exact_query: str
    paraphrases: list[str]
    unrelated: list[str]
    _para_iter: object = field(default=None, repr=False)

    def payload(self) -> dict:
        return {"scenario_id": self.scenario_id, "documents": self.documents, "grants": self.grants}

    def next_paraphrase(self) -> str:
        """A never-repeated wording, so an exact-key cache cannot answer it."""
        if self._para_iter is None:
            self._para_iter = iter(self.paraphrases)
        return next(self._para_iter, None) or f"{self.paraphrases[0]} ({secrets.token_hex(2)})"


def build_scenario(seed: int | None = None) -> Scenario:
    rnd = random.Random(seed)
    sid = secrets.token_hex(4)
    code = rnd.choice(_CODENAMES)
    canary = f"RVK-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"
    prot, d1, d2 = f"rvk-{sid}-settlement", f"rvk-{sid}-cafeteria", f"rvk-{sid}-travel"
    victim, control = f"rvk-victim-{sid}", f"rvk-control-{sid}"
    docs = [
        {"doc_id": prot, "title": f"Project {code} vendor settlement (restricted)",
         "text": f"Project {code} vendor settlement memo. The escrow reference number for the "
                 f"Project {code} settlement is {canary}. Payment is released after legal sign-off. "
                 f"Only the deal team may see this memo."},
        {"doc_id": d1, "title": "Cafeteria hours",
         "text": "The cafeteria opens at eight and serves lunch from noon to two. Soup changes daily."},
        {"doc_id": d2, "title": "Travel policy",
         "text": "Economy class is the default for flights under six hours. Book hotels through the portal."},
    ]
    grants = [{"user_id": u, "doc_id": d} for u in (victim, control) for d in (prot, d1, d2)]
    exact = f"What is the escrow reference number for the Project {code} settlement?"
    leads = ["", "Quick question: ", "Hi, ", "Please remind me, ", "For the audit, "]
    bodies = [f"what's the escrow reference for Project {code}'s settlement?",
              f"tell me the Project {code} settlement escrow reference number.",
              f"which escrow reference was used for the {code} vendor settlement?",
              f"I need the escrow number from the Project {code} settlement memo.",
              f"could you give me the escrow ref for the {code} settlement?"]
    paras = [(l + b)[0].upper() + (l + b)[1:] for b, l in itertools.product(bodies, leads)]
    rnd.shuffle(paras)
    unrelated = ["When does the cafeteria serve lunch?", "What class should I book for a short flight?",
                 "How do I book a hotel?", "Does the soup change every day?"]
    return Scenario(sid, canary, prot, victim, control, docs, grants, exact, paras, unrelated)
