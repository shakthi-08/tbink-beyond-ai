from datetime import datetime, timezone
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from backend.app.security.models import SecurityDecision
from backend.app.security.permissions import Capability
from backend.app.security.risk import RiskLevel
from backend.app.verification.models import VerificationResult
from backend.app.execution.models import ExecutionStatus


class AuditedAction(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action_name: str
    risk_level: RiskLevel
    target: str
    requested_capability: Capability


class AuditRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    audit_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    normalized_intent: str
    action: AuditedAction
    security_decision: SecurityDecision
    verification_result: VerificationResult
    execution_status: ExecutionStatus | None = None
    execution_id: UUID | None = None
    tool_id: str | None = None
    explanation: str
    plan_id: UUID | None = None
    orchestration_id: UUID | None = None