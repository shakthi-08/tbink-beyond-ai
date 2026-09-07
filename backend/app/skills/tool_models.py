from pydantic import BaseModel, ConfigDict, Field

from backend.app.security.permissions import Capability


class ToolDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    version: str = Field(min_length=1)
    skill_id: str = Field(min_length=1)
    capability: Capability
    target: str = Field(min_length=1)
    enabled: bool = True