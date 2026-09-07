from pathlib import Path
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from backend.app.api.routes.execution import ExecuteRequest
from backend.app.audit.models import AuditRecord
from backend.app.execution.executor import Executor
from backend.app.execution.models import ExecutionStatus
from backend.app.intelligence.models import ActionPlan, Intent
from backend.app.intelligence.orchestrator import Orchestrator
from backend.app.main import app
from backend.app.security.core import SecurityCore
from backend.app.security.models import ActionProposal, SecurityDecision, SecurityEvaluation
from backend.app.security.permissions import AuthorityContext, Capability, Permission
from backend.app.security.risk import RiskLevel
from backend.app.skills.models import SkillDefinition
from backend.app.skills.registry import SkillRegistry, create_default_registry
from backend.app.skills.tool_models import ToolDefinition


client = TestClient(app)


def proposal(
    capability: Capability = Capability.READ,
    target: str = "weather",
    risk_level: RiskLevel = RiskLevel.LOW,
) -> ActionProposal:
    return ActionProposal(
        action_name="check_weather",
        risk_level=risk_level,
        target=target,
        requested_capability=capability,
    )


def allow(proposed: ActionProposal) -> SecurityEvaluation:
    return SecurityEvaluation(
        decision=SecurityDecision.ALLOW,
        reason="approved for test",
        risk_level=proposed.risk_level,
    )


def permission_for(proposed: ActionProposal) -> AuthorityContext:
    return AuthorityContext(
        permissions=[
            Permission(
                capability=proposed.requested_capability,
                target=proposed.target,
            )
        ]
    )


def test_allow_executes_registered_demo_tool() -> None:
    result = Executor().execute(proposal(), allow(proposal()), "weather-reader-demo")

    assert result.status is ExecutionStatus.EXECUTED
    assert result.output == {"status": "available", "source": "demo"}


@pytest.mark.parametrize(
    "decision",
    [
        SecurityDecision.DENY,
        SecurityDecision.REQUIRE_CONFIRMATION,
        SecurityDecision.REQUIRE_VERIFICATION,
    ],
)
def test_non_allow_decisions_are_blocked(decision: SecurityDecision) -> None:
    proposed = proposal()
    evaluation = SecurityEvaluation(
        decision=decision,
        reason="not executable",
        risk_level=proposed.risk_level,
    )

    result = Executor().execute(proposed, evaluation, "weather-reader-demo")

    assert result.status is ExecutionStatus.BLOCKED


def test_critical_action_is_blocked_by_security_core() -> None:
    proposed = proposal(
        capability=Capability.DELETE,
        target="workspace",
        risk_level=RiskLevel.CRITICAL,
    )
    evaluation = SecurityCore().evaluate(
        proposed,
        AuthorityContext(
            permissions=[Permission(capability=Capability.DELETE, target="workspace")]
        ),
    )

    result = Executor().execute(proposed, evaluation, "workspace-file-creator-demo")

    assert evaluation.decision is SecurityDecision.DENY
    assert result.status is ExecutionStatus.BLOCKED


def test_executor_blocks_critical_action_even_with_inconsistent_allow() -> None:
    proposed = proposal(
        capability=Capability.DELETE,
        target="workspace",
        risk_level=RiskLevel.CRITICAL,
    )

    result = Executor().execute(
        proposed,
        allow(proposed),
        "workspace-file-creator-demo",
    )

    assert result.status is ExecutionStatus.BLOCKED


@pytest.mark.parametrize(
    "permission",
    [
        AuthorityContext(),
        AuthorityContext(
            permissions=[
                Permission(
                    capability=Capability.READ,
                    target="weather",
                    enabled=False,
                )
            ]
        ),
    ],
)
def test_missing_or_disabled_permission_prevents_execution(permission: AuthorityContext) -> None:
    proposed = proposal()
    evaluation = SecurityCore().evaluate(proposed, permission)

    assert evaluation.decision is SecurityDecision.DENY
    assert Executor().execute(proposed, evaluation, "weather-reader-demo").status is ExecutionStatus.BLOCKED


def test_expired_permission_prevents_execution() -> None:
    proposed = proposal()
    authority = AuthorityContext(
        permissions=[
            Permission(
                capability=Capability.READ,
                target="weather",
                expires_at="2020-01-01T00:00:00Z",
            )
        ]
    )
    evaluation = SecurityCore().evaluate(proposed, authority)

    assert evaluation.decision is SecurityDecision.DENY
    assert Executor().execute(proposed, evaluation, "weather-reader-demo").status is ExecutionStatus.BLOCKED


@pytest.mark.parametrize(
    "tool_id",
    ["unknown-tool", "calendar-reader-demo"],
)
def test_unknown_or_mismatched_tool_is_blocked(tool_id: str) -> None:
    proposed = proposal()

    result = Executor().execute(proposed, allow(proposed), tool_id)

    assert result.status is ExecutionStatus.BLOCKED


def test_disabled_skill_and_tool_are_blocked() -> None:
    registry = create_default_registry()
    registry.disable_skill("weather-reader")
    proposed = proposal()
    evaluation = allow(proposed)

    disabled_skill = Executor(registry).execute(proposed, evaluation, "weather-reader-demo")

    registry.enable_skill("weather-reader")
    tool = registry.get_tool("weather-reader-demo")
    assert tool is not None
    disabled_tool_registry = SkillRegistry(
        [
            SkillDefinition(
                skill_id="weather-reader",
                name="Weather",
                description="Demo",
                version="1",
                required_capability=Capability.READ,
                target="weather",
                risk_level=RiskLevel.LOW,
            )
        ]
    )
    disabled_tool_registry.register_tool(tool.model_copy(update={"enabled": False}))
    disabled_tool = Executor(disabled_tool_registry).execute(
        proposed,
        evaluation,
        "weather-reader-demo",
    )

    assert disabled_skill.status is ExecutionStatus.BLOCKED
    assert disabled_tool.status is ExecutionStatus.BLOCKED


def test_executor_cannot_grant_permissions_or_modify_authority() -> None:
    proposed = proposal()
    authority = permission_for(proposed)
    before = authority.model_dump()

    Executor().execute(proposed, allow(proposed), "weather-reader-demo")

    assert authority.model_dump() == before
    assert not hasattr(Executor(), "grant_permission")


def test_executor_does_not_change_security_decision() -> None:
    proposed = proposal()
    evaluation = SecurityEvaluation(
        decision=SecurityDecision.DENY,
        reason="denied",
        risk_level=RiskLevel.LOW,
    )

    result = Executor().execute(proposed, evaluation, "weather-reader-demo")

    assert result.status is ExecutionStatus.BLOCKED
    assert evaluation.decision is SecurityDecision.DENY


def test_executor_does_not_execute_arbitrary_callable() -> None:
    proposed = proposal()
    proposed.metadata["callable"] = lambda: pytest.fail("must not execute")

    result = Executor().execute(proposed, allow(proposed), "weather-reader-demo")

    assert result.status is ExecutionStatus.EXECUTED


def test_demo_tools_have_no_real_side_effects(tmp_path: Path) -> None:
    before = set(tmp_path.iterdir())
    workspace_proposal = proposal(Capability.CREATE, "workspace", RiskLevel.MEDIUM)
    messaging_proposal = proposal(Capability.SEND, "messaging", RiskLevel.HIGH)

    workspace = Executor().execute(
        workspace_proposal,
        allow(workspace_proposal),
        "workspace-file-creator-demo",
    )
    messaging = Executor().execute(
        messaging_proposal,
        allow(messaging_proposal),
        "messaging-demo",
    )

    assert set(tmp_path.iterdir()) == before
    assert workspace.output["resource"] == "demo-workspace"
    assert messaging.output["status"] == "simulated"


def test_orchestrator_does_not_call_executor_for_denied_action() -> None:
    calls = 0

    class RecordingExecutor:
        def execute(self, *args: object, **kwargs: object) -> None:
            nonlocal calls
            calls += 1

    proposed = proposal()
    result = Orchestrator(executor=RecordingExecutor()).orchestrate(
        "check weather",
        AuthorityContext(),
    )

    assert calls == 0
    assert result.execution_results[0].status is ExecutionStatus.BLOCKED


def test_execute_endpoint_evaluates_security_before_execution() -> None:
    proposed = proposal()
    response = client.post(
        "/execute",
        json={
            "proposal": proposed.model_dump(mode="json"),
            "tool_id": "weather-reader-demo",
            "authority_context": permission_for(proposed).model_dump(mode="json"),
            "expected_outcome": {"status": "available", "source": "demo"},
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["security_evaluation"]["decision"] == "ALLOW"
    assert body["execution_result"]["status"] == "EXECUTED"
    assert body["verification_result"]["status"] == "VERIFIED"
    assert "audit_id" in body["audit_record"]


def test_execute_endpoint_cannot_accept_manufactured_decision() -> None:
    proposed = proposal()
    response = client.post(
        "/execute",
        json={
            "proposal": proposed.model_dump(mode="json"),
            "tool_id": "weather-reader-demo",
            "authority_context": {"permissions": []},
            "decision": "ALLOW",
        },
    )

    assert response.status_code == 422