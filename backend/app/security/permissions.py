from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

class Capability(StrEnum):
    READ = "read"
    WRITE = "write"
    CREATE = "create"
    MODIFY = "modify"
    DELETE = "delete"
    SEND = "send"
    EXTERNAL_ACTION = "external_action"


class Permission(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    capability: Capability
    target: str = Field(min_length=1)
    enabled: bool = True
    expires_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    def is_valid(self, now: datetime | None = None) -> bool:
        if not self.enabled:
            return False
        if self.expires_at is None:
            return True

        current_time = now or datetime.now(timezone.utc)
        expiration = self.expires_at
        if expiration.tzinfo is None:
            expiration = expiration.replace(tzinfo=timezone.utc)
        return expiration > current_time


class AuthorityContext(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    permissions: tuple[Permission, ...] = ()

    def permits(
        self,
        capability: Capability,
        target: str,
        now: datetime | None = None,
    ) -> bool:
        return any(
            permission.capability is capability
            and permission.target == target
            and permission.is_valid(now)
            for permission in self.permissions
        )