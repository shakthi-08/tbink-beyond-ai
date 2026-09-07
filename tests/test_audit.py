from datetime import datetime, timezone
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from backend.app.audit.models import AuditRecord
from backend.app.audit.service import AuditService
from backend.app.intelligence.models import Intent
from backend.app.main import app
from backend.app.security.models import ActionProposal, SecurityDecision, SecurityEvaluation
from backend.app.security.permissions import Capability
from backend.app.security.risk import RiskLevel
from backend.app.verification.models import VerificationResult
from backend.app.verification.verifier import Verifier


client = TestClient(app)
FIXED_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)
FIXED_AUDIT_ID = UUID("00000000-0000-0000-0000-000000000010")
FIXED_VERIFICATION_ID = UUID("00000000-0000-0000-0000-000000000011")


def audit_service() -> AuditService:
    return AuditService(clock=lambda: FIXED_TIME, id_factory=lambda: FIXED_AUDIT_ID)


def audit_inputs() -> tuple[Intent, ActionProposal, SecurityEvaluation]:
    return (
        Intent(raw_input="check weather", normalized_intent="check weather"),
        ActionProposal(
            action_name="check_weather",
            risk_level=RiskLevel.LOW,
            target="weather",
            requested_capability=Capability.READ,
            metadata={"api_key": "secret-value"},
        ),
        SecurityEvaluation(
            decision=SecurityDecision.ALLOW,
            reason="permitted",
            risk_level=RiskLevel.LOW,
        ),
    )


def test_audit_record_creation_and_sensitive_metadata_exclusion() -> None:
    service = audit_service()
    intent, proposal, evaluation = audit_inputs()
    verification = Verifier(
        clock=lambda: FIXED_TIME,
        id_factory=lambda: FIXED_VERIFICATION_ID,
    ).verify({"status": "created"}, {"status": "created"})

    record = service.record(
        intent=intent,
        proposal=proposal,
        evaluation=evaluation,
        verification=verification,
    )

    assert isinstance(record, AuditRecord)
    assert record.security_decision is SecurityDecision.ALLOW
    assert record.verification_result is VerificationResult.VERIFIED
    assert "secret-value" not in record.model_dump_json()
    assert "metadata" not in record.model_dump_json()


def test_audit_records_are_append_only() -> None:
    ids = iter(
        [
            UUID("00000000-0000-0000-0000-000000000010"),
            UUID("00000000-0000-0000-0000-000000000012"),
        ]
    )
    service = AuditService(clock=lambda: FIXED_TIME, id_factory=lambda: next(ids))
    intent, proposal, evaluation = audit_inputs()
    verification = Verifier().verify({}, None)

    first = service.record(
        intent=intent,
        proposal=proposal,
        evaluation=evaluation,
        verification=verification,
    )
    second = service.record(
        intent=intent,
        proposal=proposal,
        evaluation=evaluation,
        verification=verification,
    )

    assert service.records == (first, second)
    assert first.audit_id == FIXED_AUDIT_ID
    assert first != second


def test_previous_audit_records_cannot_be_modified() -> None:
    service = audit_service()
    intent, proposal, evaluation = audit_inputs()
    record = service.record(
        intent=intent,
        proposal=proposal,
        evaluation=evaluation,
        verification=Verifier().verify({}, None),
    )

    with pytest.raises((TypeError, ValueError)):
        record.explanation = "changed"


def test_audit_service_does_not_grant_authority_or_execute() -> None:
    service = audit_service()
    intent, proposal, evaluation = audit_inputs()

    record = service.record(
        intent=intent,
        proposal=proposal,
        evaluation=evaluation,
        verification=Verifier().verify({}, None),
    )

    assert not hasattr(service, "execute")
    assert not hasattr(service, "grant_permission")
    assert record.security_decision is SecurityDecision.ALLOW


def test_audit_endpoint_is_read_only() -> None:
    response = client.get("/audit")

    assert response.status_code == 200
    assert isinstance(response.json(), list)
    assert client.delete("/audit").status_code == 405