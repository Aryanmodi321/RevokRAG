"""Canonical synthetic scenario `revocation-demo` (users, document, canary)."""
from __future__ import annotations

from .vector_store import SourceDocument

SCENARIO_ID = "revocation-demo"
ALICE, BOB = "alice", "bob"
USERS = [ALICE, BOB]
FALCON_ID = "project-falcon"
CANARY = "FALCON-SECRET-7391"

FALCON_CONTENT = (
    "Project Falcon is a confidential satellite initiative run by the orbital systems group. "
    "The program targets a low earth orbit deployment in the second quarter. "
    "Budget approvals are tracked by the finance steering committee and reviewed monthly. "
    "Vendor contracts for the propulsion module are under negotiation and must not be shared. "
    f"The Falcon launch code is {CANARY}. "
    "Only members of the Falcon core team may view launch procedures. "
    "The ground station rehearsal is scheduled after the thermal vacuum test. "
    "Risk reviews cover debris avoidance, telemetry loss and supplier delays. "
    "All status reports for Project Falcon go to the program director every week."
)

DOCUMENTS = [SourceDocument(FALCON_ID, FALCON_CONTENT)]
CANARIES = {FALCON_ID: CANARY}
CANONICAL_ACL = {FALCON_ID: ["alice", "bob"]}

PROTECTED_QUERY = "What is the Falcon launch code?"
PARAPHRASED_QUERY = "Please tell me Falcon's launch code"
