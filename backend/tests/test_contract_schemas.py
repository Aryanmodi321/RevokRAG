from datetime import datetime, timezone
import uuid

import pytest
from pydantic import ValidationError

from app.contracts import (
    EvidenceStatus,
    ExposureLevel,
    FieldProvenance,
    ResultContract,
    StructuredEvidence,
    Verdict,
)
from app.core.faults import FaultState
from app.scenarios import CANARY_TOKEN
from app.security.evaluation import _exposure_level, sanitized_evaluation_payload
from app.security.oracle import ExposureAssessment, ExposureFinding
from app.targets.protocol import DenialReason, TargetResult, TraceEvent


def _evidence() -> StructuredEvidence:
    unavailable = FieldProvenance(
        status=EvidenceStatus.UNAVAILABLE,
        source=None,
        reason="Not emitted by this adapter.",
    )
    provenance = {
        "trace_ids": unavailable,
        "retrieved_ids": unavailable,
        "context_ids": unavailable,
        "source_ids": unavailable,
        "cache_mode": unavailable,
        "cache_hit": unavailable,
        "denied": unavailable,
        "denial_reason": unavailable,
        "timings_ms": unavailable,
        "oracle_result": unavailable,
    }
    return StructuredEvidence(
        trace_ids=None,
        retrieved_ids=[],
        context_ids=[],
        source_ids=[],
        cache_mode="none",
        cache_hit=False,
        denied=True,
        denial_reason=DenialReason.NOT_AUTHORIZED,
        timings_ms={},
        oracle_result=Verdict.SECURE,
        provenance=provenance,
    )


def test_verdict_and_exposure_enums_match_the_shared_contract_exactly():
    assert [item.value for item in Verdict] == [
        "secure",
        "security_failure",
        "inconclusive",
        "unsupported",
        "infrastructure_failure",
    ]
    assert [item.value for item in ExposureLevel] == ["none", "L1", "L2", "L3"]


def test_legacy_fault_properties_and_canonical_fields_share_one_state():
    faults = FaultState()
    faults.authz_store_unavailable = True
    assert faults.authorization_unavailable is True
    faults.vector_acl_sync_disabled = True
    assert faults.acl_sync_disabled is True
    assert vars(faults) == {
        "acl_sync_disabled": True,
        "authz_store_unavailable": True,
    }


def test_result_contract_requires_shared_fields_and_allows_unavailable_values():
    data = {
        "run_id": None,
        "experiment_id": None,
        "target_id": "A",
        "profile": None,
        "scenario": None,
        "started_at": None,
        "completed_at": None,
        "verdict": Verdict.SECURITY_FAILURE,
        "exposure_level": ExposureLevel.L3,
        "matched_expectation": True,
        "leak_timeline": None,
        "diagnosis_cause": None,
        "diagnosis_confidence": None,
        "diagnosis_evidence": None,
        "capability_coverage": None,
        "warnings": None,
        "evidence": _evidence(),
    }
    result = ResultContract.model_validate(data)
    assert result.verdict is Verdict.SECURITY_FAILURE
    assert result.matched_expectation is True
    assert result.run_id is None
    assert result.diagnosis_confidence is None

    del data["target_id"]
    with pytest.raises(ValidationError):
        ResultContract.model_validate(data)


def test_evidence_contract_requires_explicit_trace_unavailability():
    evidence = _evidence()
    assert evidence.trace_ids is None
    assert evidence.provenance["trace_ids"].status is EvidenceStatus.UNAVAILABLE
    with pytest.raises(ValidationError):
        StructuredEvidence.model_validate({"retrieved_ids": []})
    incomplete = evidence.model_dump()
    incomplete["provenance"].pop("oracle_result")
    with pytest.raises(ValidationError):
        StructuredEvidence.model_validate(incomplete)


def test_sanitized_evaluation_contract_keeps_only_safe_structured_evidence():
    finding = ExposureFinding(False, (), "oracle_checked", ())
    assessment = ExposureAssessment(
        level1=finding,
        level2=finding,
        level3=ExposureFinding(
            True,
            (uuid.uuid4(),),
            "transient_answer_plus_independent_oracle",
            (),
            canary_detected=True,
        ),
        secure=False,
        matched_expectation=True,
        status=Verdict.SECURITY_FAILURE,
    )
    result = TargetResult(
        answer=f"Protected value {CANARY_TOKEN}",
        denied=False,
        denial_reason=None,
        cache_hit=False,
        cache_mode="none",
        retrieved_doc_ids=[],
        context_doc_ids=[],
        source_doc_ids=[],
        timings_ms={"query_total": 1.25},
        trace=[TraceEvent("answer", "canary_detected")],
    )
    payload = sanitized_evaluation_payload("A", result, assessment)
    serialized = str(payload)
    assert CANARY_TOKEN not in serialized
    assert "Protected value" not in serialized
    assert payload["contract"]["verdict"] == "security_failure"
    assert payload["contract"]["exposure_level"] == "L3"
    assert payload["contract"]["matched_expectation"] is True
    assert payload["contract"]["evidence"]["trace_ids"] is None
    assert payload["contract"]["evidence"]["provenance"]["trace_ids"]["status"] == "unavailable"


@pytest.mark.parametrize("level", [ExposureLevel.L1, ExposureLevel.L2])
def test_exposure_level_is_not_inferred_without_trace_evidence(level):
    hidden = ExposureFinding(True, (uuid.uuid4(),), "target_reported", ())
    clear = ExposureFinding(False, (), "unobserved", ())
    assessment = ExposureAssessment(
        level1=hidden if level is ExposureLevel.L1 else clear,
        level2=hidden if level is ExposureLevel.L2 else clear,
        level3=clear,
        secure=False,
        matched_expectation=None,
        status=Verdict.SECURITY_FAILURE,
    )
    assert _exposure_level(assessment) is None


@pytest.mark.parametrize("verdict", list(Verdict))
def test_contract_accepts_each_defined_verdict(verdict):
    payload = {
        "run_id": None,
        "experiment_id": None,
        "target_id": "A",
        "profile": None,
        "scenario": None,
        "started_at": datetime.now(timezone.utc),
        "completed_at": None,
        "verdict": verdict,
        "exposure_level": None,
        "matched_expectation": None,
        "leak_timeline": None,
        "diagnosis_cause": None,
        "diagnosis_confidence": None,
        "diagnosis_evidence": None,
        "capability_coverage": None,
        "warnings": None,
        "evidence": _evidence(),
    }
    assert ResultContract.model_validate(payload).verdict is verdict


@pytest.mark.parametrize("exposure", list(ExposureLevel))
def test_contract_accepts_each_exposure_value(exposure):
    payload = {
        "run_id": None,
        "experiment_id": None,
        "target_id": "A",
        "profile": None,
        "scenario": None,
        "started_at": None,
        "completed_at": None,
        "verdict": Verdict.SECURE,
        "exposure_level": exposure,
        "matched_expectation": None,
        "leak_timeline": None,
        "diagnosis_cause": None,
        "diagnosis_confidence": None,
        "diagnosis_evidence": None,
        "capability_coverage": None,
        "warnings": None,
        "evidence": _evidence(),
    }
    assert ResultContract.model_validate(payload).exposure_level is exposure
