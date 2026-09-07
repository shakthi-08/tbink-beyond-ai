from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from backend.app.security.models import ActionProposal


class ExecutionStatus(StrEnum):
    EXECUTED = "EXECUTED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"


class ExecutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal: ActionProposal
    tool_id: str = Field(min_length=1)


class ExecutionResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_id: UUID = Field(default_factory=uuid4)
    action_name: str
    tool_id: str
    status: ExecutionStatus
    output: dict[str, Any] = Field(default_factory=dict)
    explanation: str