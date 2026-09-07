from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from backend.app.security.models import ActionProposal
from backend.app.security.risk import RiskLevel
from backend.app.security.permissions import Capability


class Intent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    raw_input: str = Field(min_length=1)
    normalized_intent: str = Field(min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ActionPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    plan_id: UUID = Field(default_factory=uuid4)
    intent: Intent
    proposals: tuple[ActionProposal, ...] = ()
    explanation: str
    status: str


class IntentPlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input: str = Field(min_length=1)


def supported_proposal(
    *,
    action_name: str,
    risk_level: RiskLevel,
    target: str,
    capability: Capability,
) -> ActionProposal:
    return ActionProposal(
        action_name=action_name,
        risk_level=risk_level,
        target=target,
        requested_capability=capability,
    )