from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class VerificationResult(StrEnum):
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    NOT_RUN = "NOT_RUN"


VerificationStatus = VerificationResult


class VerificationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    verification_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_outcome: dict[str, Any]
    observed_outcome: dict[str, Any] | None = None
    status: VerificationResult
    explanation: str


class VerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_outcome: dict[str, Any]
    observed_outcome: dict[str, Any] | None = None