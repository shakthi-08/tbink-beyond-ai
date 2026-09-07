from collections.abc import Callable
from typing import Any
from uuid import UUID, uuid4

from backend.app.execution.models import ExecutionResult, ExecutionStatus
from backend.app.security.models import ActionProposal, SecurityDecision, SecurityEvaluation
from backend.app.security.risk import RiskLevel
from backend.app.skills.registry import SkillRegistry, default_skill_registry


class Executor:
    """Runs only fixed local demos after an existing SecurityCore ALLOW."""

    def __init__(
        self,
        registry: SkillRegistry | None = None,
        id_factory: Callable[[], UUID] | None = None,
    ) -> None:
        self._registry = registry or default_skill_registry
        self._id_factory = id_factory or uuid4
        self._demo_tools: dict[str, Callable[[], dict[str, Any]]] = {
            "weather-reader-demo": lambda: {"status": "available", "source": "demo"},
            "calendar-reader-demo": lambda: {
                "status": "available",
                "events": [],
                "source": "demo",
            },
            "workspace-file-creator-demo": lambda: {
                "status": "created",
                "resource": "demo-workspace",
                "source": "demo",
            },
            "messaging-demo": lambda: {
                "status": "simulated",
                "destination": "demo",
                "source": "demo",
            },
        }

    def execute(
        self,
        proposal: ActionProposal,
        evaluation: SecurityEvaluation,
        tool_id: str,
    ) -> ExecutionResult:
        if proposal.risk_level is RiskLevel.CRITICAL:
            return self._blocked(proposal, tool_id, "Critical-risk actions cannot be executed.")
        if evaluation.decision is not SecurityDecision.ALLOW:
            return self._blocked(proposal, tool_id, "Security Core did not allow execution.")

        tool = self._registry.get_tool(tool_id)
        if tool is None:
            return self._blocked(proposal, tool_id, "The requested tool is not registered.")

        skill = self._registry.get_skill(tool.skill_id)
        if skill is None:
            return self._blocked(proposal, tool_id, "The tool references an unknown skill.")
        if not skill.enabled:
            return self._blocked(proposal, tool_id, "The associated skill is disabled.")
        if not tool.enabled:
            return self._blocked(proposal, tool_id, "The requested tool is disabled.")
        if tool.capability is not proposal.requested_capability:
            return self._blocked(proposal, tool_id, "The tool capability does not match the proposal.")
        if tool.target != proposal.target:
            return self._blocked(proposal, tool_id, "The tool target does not match the proposal.")

        demo = self._demo_tools.get(tool_id)
        if demo is None:
            return self._blocked(proposal, tool_id, "The tool is not on the execution allow-list.")

        try:
            output = demo()
        except Exception as error:
            return ExecutionResult(
                execution_id=self._id_factory(),
                action_name=proposal.action_name,
                tool_id=tool_id,
                status=ExecutionStatus.FAILED,
                explanation=f"The controlled demo failed: {error}",
            )

        return ExecutionResult(
            execution_id=self._id_factory(),
            action_name=proposal.action_name,
            tool_id=tool_id,
            status=ExecutionStatus.EXECUTED,
            output=output,
            explanation="Controlled local demonstration executed; no real-world side effect occurred.",
        )

    def _blocked(self, proposal: ActionProposal, tool_id: str, reason: str) -> ExecutionResult:
        return ExecutionResult(
            execution_id=self._id_factory(),
            action_name=proposal.action_name,
            tool_id=tool_id,
            status=ExecutionStatus.BLOCKED,
            explanation=reason,
        )