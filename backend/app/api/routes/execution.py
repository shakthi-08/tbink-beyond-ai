from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field

from backend.app.audit.models import AuditRecord
from backend.app.audit.service import default_audit_service
from backend.app.execution.executor import Executor
from backend.app.execution.models import ExecutionRequest, ExecutionResult
from backend.app.intelligence.models import Intent
from backend.app.security.core import SecurityCore
from backend.app.security.models import ActionProposal, SecurityEvaluation
from backend.app.security.permissions import AuthorityContext
from backend.app.verification.models import VerificationRecord
from backend.app.verification.verifier import Verifier


class ExecuteRequest(ExecutionRequest):
    authority_context: AuthorityContext
    expected_outcome: dict[str, Any] = Field(default_factory=dict)
    observed_outcome: dict[str, Any] | None = None


class ExecuteResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    proposal: ActionProposal
    security_evaluation: SecurityEvaluation
    execution_result: ExecutionResult
    verification_result: VerificationRecord
    audit_record: AuditRecord


router = APIRouter(tags=["execution"])


@router.post("/execute", response_model=ExecuteResponse)
def execute(request: ExecuteRequest) -> ExecuteResponse:
    security_evaluation = SecurityCore().evaluate(
        request.proposal,
        request.authority_context,
    )
    execution_result = Executor().execute(
        request.proposal,
        security_evaluation,
        request.tool_id,
    )
    verifier = Verifier()
    observed = request.observed_outcome
    if execution_result.status.value != "EXECUTED" and observed is None:
        observed = None
    elif observed is None:
        observed = execution_result.output
    verification_result = verifier.verify(request.expected_outcome, observed)
    audit_record = default_audit_service.record(
        intent=Intent(
            raw_input=request.proposal.action_name,
            normalized_intent=request.proposal.action_name,
        ),
        proposal=request.proposal,
        evaluation=security_evaluation,
        execution=execution_result,
        verification=verification_result,
    )
    return ExecuteResponse(
        proposal=request.proposal,
        security_evaluation=security_evaluation,
        execution_result=execution_result,
        verification_result=verification_result,
        audit_record=audit_record,
    )