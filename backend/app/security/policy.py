from collections.abc import Iterable

from backend.app.security.models import ActionProposal, RiskLevel, SecurityDecision


class SecurityPolicy:
    """Immutable baseline policy for proposed actions."""

    def __init__(self, permitted_medium_capabilities: Iterable[str] | None = None) -> None:
        self._permitted_medium_capabilities = (
            None
            if permitted_medium_capabilities is None
            else frozenset(permitted_medium_capabilities)
        )

    def evaluate(self, action: ActionProposal) -> tuple[SecurityDecision, str]:
        if action.risk_level is RiskLevel.LOW:
            return SecurityDecision.ALLOW, "Low-risk actions are allowed by baseline policy."

        if action.risk_level is RiskLevel.MEDIUM:
            if (
                self._permitted_medium_capabilities is None
                or action.requested_capability in self._permitted_medium_capabilities
            ):
                return SecurityDecision.ALLOW, "The requested medium-risk capability is permitted by policy."
            return SecurityDecision.DENY, "The requested medium-risk capability is not permitted by policy."

        if action.risk_level is RiskLevel.HIGH:
            return SecurityDecision.REQUIRE_CONFIRMATION, "High-risk actions require explicit user confirmation."

        return SecurityDecision.DENY, "Critical-risk actions are denied by default."