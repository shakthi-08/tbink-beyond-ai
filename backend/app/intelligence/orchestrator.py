from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from backend.app.audit.models import AuditRecord
from backend.app.audit.service import AuditService, default_audit_service
from backend.app.intelligence.models import ActionPlan, Intent
from backend.app.intelligence.planner import Planner
from backend.app.security.core import SecurityCore
from backend.app.security.models import ActionProposal, SecurityDecision, SecurityEvaluation
from backend.app.security.permissions import AuthorityContext
from backend.app.verification.models import VerificationRecord
from backend.app.verification.verifier import Verifier


class OrchestrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input: str = Field(min_length=1)
    authority_context: AuthorityContext
    expected_outcome: dict[str, Any] | None = None
    observed_outcome: dict[str, Any] | None = None


class OrchestrationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    orchestration_id: UUID = Field(default_factory=uuid4)
    plan_id: UUID
    intent: Intent
    proposals: tuple[ActionProposal, ...]
    evaluations: tuple[SecurityEvaluation, ...]
    verifications: tuple[VerificationRecord, ...]
    audit_records: tuple[AuditRecord, ...]
    status: str
    explanation: str


class Orchestrator:
    """Coordinates planning and security evaluation without executing proposals."""

    def __init__(
        self,
        planner: Planner | None = None,
        security_core: SecurityCore | None = None,
        verifier: Verifier | None = None,
        audit_service: AuditService | None = None,
    ) -> None:
        self._planner = planner or Planner()
        self._security_core = security_core or SecurityCore()
        self._verifier = verifier or Verifier()
        self._audit_service = audit_service or default_audit_service

    def orchestrate(
        self,
        user_input: str,
        authority_context: AuthorityContext,
        expected_outcome: dict[str, Any] | None = None,
        observed_outcome: dict[str, Any] | None = None,
    ) -> OrchestrationResult:
        plan = self._planner.plan_input(user_input)
        orchestration_id = uuid4()

        if not plan.proposals:
            return self._result_for_plan(
                plan,
                orchestration_id,
                (),
                (),
                (),
                plan.explanation,
                plan.status,
            )

        evaluations = tuple(
            self._security_core.evaluate(proposal, authority_context)
            for proposal in plan.proposals
        )
        expected = expected_outcome or {}
        verifications = tuple(
            self._verify_evidence(evaluation, expected, observed_outcome)
            for evaluation in evaluations
        )
        audit_records = tuple(
            self._audit_service.record(
                intent=plan.intent,
                proposal=proposal,
                evaluation=evaluation,
                verification=verification,
                plan_id=plan.plan_id,
                orchestration_id=orchestration_id,
            )
            for proposal, evaluation, verification in zip(
                plan.proposals,
                evaluations,
                verifications,
                strict=True,
            )
        )
        return self._result_for_plan(
            plan,
            orchestration_id,
            evaluations,
            verifications,
            audit_records,
            "Planning, Security Core evaluation, verification, and audit recording completed; no action was executed.",
            "evaluated",
        )

    def _verify_evidence(
        self,
        evaluation: SecurityEvaluation,
        expected_outcome: dict[str, Any],
        observed_outcome: dict[str, Any] | None,
    ) -> VerificationRecord:
        if evaluation.decision is SecurityDecision.DENY:
            return self._verifier.verify(expected_outcome, None)
        return self._verifier.verify(expected_outcome, observed_outcome)

    def _result_for_plan(
        self,
        plan: ActionPlan,
        orchestration_id: UUID,
        evaluations: tuple[SecurityEvaluation, ...],
        verifications: tuple[VerificationRecord, ...],
        audit_records: tuple[AuditRecord, ...],
        explanation: str,
        status: str,
    ) -> OrchestrationResult:
        return OrchestrationResult(
            orchestration_id=orchestration_id,
            plan_id=plan.plan_id,
            intent=plan.intent,
            proposals=plan.proposals,
            evaluations=evaluations,
            verifications=verifications,
            audit_records=audit_records,
            status=status,
            explanation=explanation,
        )