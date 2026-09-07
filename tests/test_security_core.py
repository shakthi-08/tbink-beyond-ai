from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from backend.app.main import app
from backend.app.security.core import SecurityCore
from backend.app.security.models import ActionProposal, RiskLevel, SecurityDecision
from backend.app.security.permissions import AuthorityContext, Capability, Permission
from backend.app.security.policy import SecurityPolicy


client = TestClient(app)


def make_action(risk_level: RiskLevel, capability: str = "read") -> ActionProposal:
    return ActionProposal(
        action_name="inspect_resource",
        risk_level=risk_level,
        target="workspace",
        requested_capability=capability,
    )


def authority_for(action: ActionProposal, **permission_fields: object) -> AuthorityContext:
    return AuthorityContext(
        permissions=[
            Permission(
                capability=action.requested_capability,
                target=action.target,
                **permission_fields,
            )
        ]
    )


def test_low_action_is_allowed() -> None:
    action = make_action(RiskLevel.LOW)
    result = SecurityCore().evaluate(action, authority_for(action))

    assert result.decision is SecurityDecision.ALLOW
    assert result.risk_level is RiskLevel.LOW


def test_high_action_requires_confirmation() -> None:
    action = make_action(RiskLevel.HIGH)
    result = SecurityCore().evaluate(action, authority_for(action))

    assert result.decision is SecurityDecision.REQUIRE_CONFIRMATION


def test_critical_action_is_denied() -> None:
    action = make_action(RiskLevel.CRITICAL)
    result = SecurityCore().evaluate(action, authority_for(action))

    assert result.decision is SecurityDecision.DENY


def test_medium_action_follows_policy() -> None:
    permitted = SecurityCore(SecurityPolicy(permitted_medium_capabilities={"read"}))
    denied = SecurityCore()

    action = make_action(RiskLevel.MEDIUM)
    assert permitted.evaluate(action, authority_for(action)).decision is SecurityDecision.ALLOW
    assert denied.evaluate(action, authority_for(action)).decision is SecurityDecision.ALLOW


def test_security_core_does_not_execute_metadata_callable() -> None:
    executed = False

    def forbidden_execution() -> None:
        nonlocal executed
        executed = True

    action = make_action(RiskLevel.LOW)
    action.metadata["callable"] = forbidden_execution

    SecurityCore().evaluate(action, authority_for(action))

    assert executed is False


def test_action_proposal_cannot_change_risk_classification() -> None:
    action = make_action(RiskLevel.LOW)

    with pytest.raises(ValidationError):
        action.risk_level = RiskLevel.CRITICAL


def test_invalid_risk_value_is_rejected_by_api() -> None:
    response = client.post("/security/evaluate", json={"action": {
        "action_name": "inspect_resource",
        "risk_level": "LOW",
        "target": "workspace",
        "requested_capability": "unsupported",
    }, "authority": {"permissions": []}})

    assert response.status_code == 422


def test_missing_permission_is_denied() -> None:
    action = make_action(RiskLevel.LOW)

    result = SecurityCore().evaluate(action, AuthorityContext())

    assert result.decision is SecurityDecision.DENY


def test_missing_medium_permission_is_denied() -> None:
    action = make_action(RiskLevel.MEDIUM)

    result = SecurityCore().evaluate(action, AuthorityContext())

    assert result.decision is SecurityDecision.DENY


def test_missing_high_permission_is_denied() -> None:
    action = make_action(RiskLevel.HIGH)

    result = SecurityCore().evaluate(action, AuthorityContext())

    assert result.decision is SecurityDecision.DENY


def test_wrong_target_is_denied() -> None:
    action = make_action(RiskLevel.LOW)
    authority = AuthorityContext(
        permissions=[Permission(capability=Capability.READ, target="private_messages")]
    )

    result = SecurityCore().evaluate(action, authority)

    assert result.decision is SecurityDecision.DENY


def test_expired_permission_is_denied() -> None:
    action = make_action(RiskLevel.LOW)
    authority = authority_for(
        action,
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
    )

    result = SecurityCore().evaluate(action, authority)

    assert result.decision is SecurityDecision.DENY


def test_disabled_permission_is_denied() -> None:
    action = make_action(RiskLevel.LOW)
    authority = authority_for(action, enabled=False)

    result = SecurityCore().evaluate(action, authority)

    assert result.decision is SecurityDecision.DENY


def test_action_cannot_grant_itself_permission() -> None:
    action = make_action(RiskLevel.LOW)
    action.metadata["permissions"] = [{"capability": "read", "target": "workspace"}]

    result = SecurityCore().evaluate(action, AuthorityContext())

    assert result.decision is SecurityDecision.DENY


def test_action_cannot_change_authority_context() -> None:
    action = make_action(RiskLevel.LOW)
    authority = AuthorityContext()

    with pytest.raises(ValidationError):
        authority.permissions = [Permission(capability=Capability.READ, target="workspace")]


def test_invalid_capability_is_rejected() -> None:
    with pytest.raises(ValidationError):
        make_action(RiskLevel.LOW, capability="unsupported")