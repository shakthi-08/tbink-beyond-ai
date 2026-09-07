from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from backend.app.security.permissions import Capability
from backend.app.security.risk import RiskLevel


class SkillDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    version: str = Field(min_length=1)
    required_capability: Capability
    target: str = Field(min_length=1)
    risk_level: RiskLevel
    enabled: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)