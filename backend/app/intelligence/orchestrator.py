from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from backend.app.intelligence.models import ActionPlan, Intent
from backend.app.intelligence.planner import Planner
from backend.app.security.core import SecurityCore
from backend.app.security.models import ActionProposal, SecurityEvaluation
from backend.app.security.permissions import AuthorityContext


class OrchestrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input: str = Field(min_length=1)
    authority_context: AuthorityContext


class OrchestrationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    orchestration_id: UUID = Field(default_factory=uuid4)
    plan_id: UUID
    intent: Intent
    proposals: tuple[ActionProposal, ...]
    evaluations: tuple[SecurityEvaluation, ...]
    status: str
    explanation: str


class Orchestrator:
    """Coordinates planning and security evaluation without executing proposals."""

    def __init__(
        self,
        planner: Planner | None = None,
        security_core: SecurityCore | None = None,
    ) -> None:
        self._planner = planner or Planner()
        self._security_core = security_core or SecurityCore()

    def orchestrate(
        self,
        user_input: str,
        authority_context: AuthorityContext,
    ) -> OrchestrationResult:
        plan = self._planner.plan_input(user_input)

        if not plan.proposals:
            return self._result_for_plan(plan, (), plan.explanation, plan.status)

        evaluations = tuple(
            self._security_core.evaluate(proposal, authority_context)
            for proposal in plan.proposals
        )
        return self._result_for_plan(
            plan,
            evaluations,
            "Planning completed and Security Core evaluations were returned; no action was executed.",
            "evaluated",
        )

    def _result_for_plan(
        self,
        plan: ActionPlan,
        evaluations: tuple[SecurityEvaluation, ...],
        explanation: str,
        status: str,
    ) -> OrchestrationResult:
        return OrchestrationResult(
            plan_id=plan.plan_id,
            intent=plan.intent,
            proposals=plan.proposals,
            evaluations=evaluations,
            status=status,
            explanation=explanation,
        )