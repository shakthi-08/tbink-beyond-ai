from backend.app.security.models import ActionProposal, SecurityDecision, SecurityEvaluation
from backend.app.security.permissions import AuthorityContext
from backend.app.security.policy import SecurityPolicy
from backend.app.security.risk import RiskLevel


class SecurityCore:
    """Authority boundary that evaluates proposals without executing them."""

    def __init__(self, policy: SecurityPolicy | None = None) -> None:
        self._policy = policy or SecurityPolicy()

    def evaluate(self, action: ActionProposal, authority: AuthorityContext) -> SecurityEvaluation:
        if action.risk_level is RiskLevel.CRITICAL:
            return SecurityEvaluation(
                decision=SecurityDecision.DENY,
                reason="Critical-risk actions are denied by default.",
                risk_level=action.risk_level,
            )

        if not authority.permits(action.requested_capability, action.target):
            return SecurityEvaluation(
                decision=SecurityDecision.DENY,
                reason="No valid permission authorizes this capability for the requested target.",
                risk_level=action.risk_level,
            )

        decision, reason = self._policy.evaluate(action)
        return SecurityEvaluation(
            decision=decision,
            reason=reason,
            risk_level=action.risk_level,
        )