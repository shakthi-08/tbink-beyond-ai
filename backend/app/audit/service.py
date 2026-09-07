from collections.abc import Callable
from datetime import datetime, timezone
from uuid import UUID, uuid4

from backend.app.audit.models import AuditRecord, AuditedAction
from backend.app.intelligence.models import Intent
from backend.app.security.models import ActionProposal, SecurityEvaluation
from backend.app.execution.models import ExecutionResult
from backend.app.verification.models import VerificationRecord


class AuditService:
    """Append-only in-memory audit storage with no authority or execution behavior."""

    def __init__(
        self,
        clock: Callable[[], datetime] | None = None,
        id_factory: Callable[[], UUID] | None = None,
    ) -> None:
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._id_factory = id_factory or uuid4
        self._records: list[AuditRecord] = []

    def record(
        self,
        *,
        intent: Intent,
        proposal: ActionProposal,
        evaluation: SecurityEvaluation,
        verification: VerificationRecord,
        execution: ExecutionResult | None = None,
        plan_id: UUID | None = None,
        orchestration_id: UUID | None = None,
    ) -> AuditRecord:
        audit_record = AuditRecord(
            audit_id=self._id_factory(),
            timestamp=self._clock(),
            normalized_intent=intent.normalized_intent,
            action=AuditedAction(
                action_name=proposal.action_name,
                risk_level=proposal.risk_level,
                target=proposal.target,
                requested_capability=proposal.requested_capability,
            ),
            security_decision=evaluation.decision,
            verification_result=verification.status,
            execution_status=execution.status if execution else None,
            execution_id=execution.execution_id if execution else None,
            tool_id=execution.tool_id if execution else None,
            explanation=evaluation.reason,
            plan_id=plan_id,
            orchestration_id=orchestration_id,
        )
        self._records.append(audit_record)
        return audit_record

    @property
    def records(self) -> tuple[AuditRecord, ...]:
        return tuple(self._records)


default_audit_service = AuditService()