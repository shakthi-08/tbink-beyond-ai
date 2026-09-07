from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SecurityDecision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_CONFIRMATION = "REQUIRE_CONFIRMATION"
    REQUIRE_VERIFICATION = "REQUIRE_VERIFICATION"


class ActionProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action_name: str = Field(min_length=1)
    risk_level: RiskLevel
    target: str = Field(min_length=1)
    requested_capability: str = Field(min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SecurityEvaluation(BaseModel):
    model_config = ConfigDict(frozen=True)

    decision: SecurityDecision
    reason: str
    risk_level: RiskLevel