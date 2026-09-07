from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from backend.app.intelligence.models import ActionPlan
from backend.app.intelligence.orchestrator import Orchestrator
from backend.app.intelligence.planner import Planner
from backend.app.main import app
from backend.app.security.core import SecurityCore
from backend.app.security.models import ActionProposal, SecurityDecision, SecurityEvaluation
from backend.app.security.permissions import AuthorityContext, Capability, Permission
from backend.app.security.policy import SecurityPolicy
from backend.app.security.risk import RiskLevel


client = TestClient(app)


def authority(capability: Capability, target: str, **fields: object) -> AuthorityContext:
    return AuthorityContext(
        permissions=[Permission(capability=capability, target=target, **fields)]
    )


def evaluate(input_text: str, authority_context: AuthorityContext) -> dict:
    response = client.post(
        "/orchestrate",
        json={"input": input_text, "authority_context": authority_context.model_dump(mode="json")},
    )
    assert response.status_code == 200
    return response.json()


def test_low_action_with_matching_permission_is_allowed() -> None:
    result = evaluate("check weather", authority(Capability.READ, "weather"))

    assert result["evaluations"][0]["decision"] == SecurityDecision.ALLOW


def test_low_action_without_permission_is_denied() -> None:
    result = evaluate("check weather", AuthorityContext())

    assert result["evaluations"][0]["decision"] == SecurityDecision.DENY


def test_medium_action_with_permission_is_policy_controlled() -> None:
    result = evaluate("create file", authority(Capability.CREATE, "workspace"))

    assert result["evaluations"][0]["decision"] == SecurityDecision.ALLOW


def test_high_action_with_permission_requires_confirmation() -> None:
    result = evaluate("send message", authority(Capability.SEND, "messaging"))

    assert result["evaluations"][0]["decision"] == SecurityDecision.REQUIRE_CONFIRMATION


def test_high_action_without_permission_is_denied() -> None:
    result = evaluate("send message", AuthorityContext())

    assert result["evaluations"][0]["decision"] == SecurityDecision.DENY


def test_critical_action_is_denied() -> None:
    critical_action = ActionProposal(
        action_name="critical_operation",
        risk_level=RiskLevel.CRITICAL,
        target="workspace",
        requested_capability=Capability.DELETE,
    )
    core = SecurityCore()

    result = core.evaluate(critical_action, authority(Capability.DELETE, "workspace"))

    assert result.decision is SecurityDecision.DENY


def test_expired_permission_is_denied() -> None:
    result = evaluate(
        "check weather",
        authority(
            Capability.READ,
            "weather",
            expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        ),
    )

    assert result["evaluations"][0]["decision"] == SecurityDecision.DENY


def test_disabled_permission_is_denied() -> None:
    result = evaluate(
        "check weather",
        authority(Capability.READ, "weather", enabled=False),
    )

    assert result["evaluations"][0]["decision"] == SecurityDecision.DENY


def test_unsupported_intent_has_no_proposal_or_evaluation() -> None:
    result = evaluate("book a flight", AuthorityContext())

    assert result["status"] == "unsupported"
    assert result["proposals"] == []
    assert result["evaluations"] == []


def test_orchestrator_cannot_grant_permission() -> None:
    result = evaluate("check weather", AuthorityContext())

    assert result["evaluations"][0]["decision"] == SecurityDecision.DENY


def test_orchestrator_does_not_mutate_authority_context() -> None:
    authority_context = authority(Capability.READ, "weather")
    before = authority_context.model_dump()

    Orchestrator().orchestrate("check weather", authority_context)

    assert authority_context.model_dump() == before


def test_planner_remains_proposal_only() -> None:
    plan = Planner().plan_input("send message")

    assert isinstance(plan, ActionPlan)
    assert plan.status == "proposed"
    assert not hasattr(plan, "execute")


def test_orchestrator_coordinates_security_without_execution() -> None:
    calls: list[ActionProposal] = []

    class RecordingSecurityCore:
        def evaluate(
            self,
            action: ActionProposal,
            authority_context: AuthorityContext,
        ) -> SecurityEvaluation:
            calls.append(action)
            assert authority_context.permissions
            return SecurityEvaluation(
                decision=SecurityDecision.DENY,
                reason="recorded evaluation",
                risk_level=action.risk_level,
            )

    result = Orchestrator(
        planner=Planner(),
        security_core=RecordingSecurityCore(),  # type: ignore[arg-type]
    ).orchestrate("check weather", authority(Capability.READ, "weather"))

    assert len(calls) == 1
    assert result.evaluations[0].reason == "recorded evaluation"
    assert not hasattr(result, "execute")


def test_medium_policy_can_deny_after_permission_check() -> None:
    action = ActionProposal(
        action_name="create_file",
        risk_level=RiskLevel.MEDIUM,
        target="workspace",
        requested_capability=Capability.CREATE,
    )
    core = SecurityCore(SecurityPolicy(permitted_medium_capabilities={"read"}))

    result = core.evaluate(action, authority(Capability.CREATE, "workspace"))

    assert result.decision is SecurityDecision.DENY