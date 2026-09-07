from backend.app.security.models import ActionProposal, SecurityEvaluation
from backend.app.security.policy import SecurityPolicy


class SecurityCore:
    """Authority boundary that evaluates proposals without executing them."""

    def __init__(self, policy: SecurityPolicy | None = None) -> None:
        self._policy = policy or SecurityPolicy()

    def evaluate(self, action: ActionProposal) -> SecurityEvaluation:
        decision, reason = self._policy.evaluate(action)
        return SecurityEvaluation(
            decision=decision,
            reason=reason,
            risk_level=action.risk_level,
        )