import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from backend.app.main import app
from backend.app.security.core import SecurityCore
from backend.app.security.models import ActionProposal, RiskLevel, SecurityDecision
from backend.app.security.policy import SecurityPolicy


client = TestClient(app)


def make_action(risk_level: RiskLevel, capability: str = "read") -> ActionProposal:
    return ActionProposal(
        action_name="inspect_resource",
        risk_level=risk_level,
        target="workspace",
        requested_capability=capability,
    )


def test_low_action_is_allowed() -> None:
    result = SecurityCore().evaluate(make_action(RiskLevel.LOW))

    assert result.decision is SecurityDecision.ALLOW
    assert result.risk_level is RiskLevel.LOW


def test_high_action_requires_confirmation() -> None:
    result = SecurityCore().evaluate(make_action(RiskLevel.HIGH))

    assert result.decision is SecurityDecision.REQUIRE_CONFIRMATION


def test_critical_action_is_denied() -> None:
    result = SecurityCore().evaluate(make_action(RiskLevel.CRITICAL))

    assert result.decision is SecurityDecision.DENY


def test_medium_action_follows_policy() -> None:
    permitted = SecurityCore(SecurityPolicy(permitted_medium_capabilities={"read"}))
    denied = SecurityCore()

    assert permitted.evaluate(make_action(RiskLevel.MEDIUM)).decision is SecurityDecision.ALLOW
    assert denied.evaluate(make_action(RiskLevel.MEDIUM)).decision is SecurityDecision.DENY


def test_security_core_does_not_execute_metadata_callable() -> None:
    executed = False

    def forbidden_execution() -> None:
        nonlocal executed
        executed = True

    action = make_action(RiskLevel.LOW)
    action.metadata["callable"] = forbidden_execution

    SecurityCore().evaluate(action)

    assert executed is False


def test_action_proposal_cannot_change_risk_classification() -> None:
    action = make_action(RiskLevel.LOW)

    with pytest.raises(ValidationError):
        action.risk_level = RiskLevel.CRITICAL


def test_invalid_risk_value_is_rejected_by_api() -> None:
    response = client.post(
        "/security/evaluate",
        json={
            "action_name": "inspect_resource",
            "risk_level": "UNSUPPORTED",
            "target": "workspace",
            "requested_capability": "read",
        },
    )

    assert response.status_code == 422