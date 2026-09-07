from collections.abc import Callable

from backend.app.intelligence.models import ActionPlan, Intent, supported_proposal
from backend.app.security.models import ActionProposal
from backend.app.security.permissions import Capability
from backend.app.security.risk import RiskLevel


class Planner:
    """Deterministically converts intent into proposals without authorizing or executing them."""

    _SUPPORTED_INTENTS: dict[str, Callable[[], ActionProposal]] = {
        "check weather": lambda: supported_proposal(
            action_name="check_weather",
            risk_level=RiskLevel.LOW,
            target="weather",
            capability=Capability.READ,
        ),
        "read calendar": lambda: supported_proposal(
            action_name="read_calendar",
            risk_level=RiskLevel.LOW,
            target="calendar",
            capability=Capability.READ,
        ),
        "create file": lambda: supported_proposal(
            action_name="create_file",
            risk_level=RiskLevel.MEDIUM,
            target="workspace",
            capability=Capability.CREATE,
        ),
        "send message": lambda: supported_proposal(
            action_name="send_message",
            risk_level=RiskLevel.HIGH,
            target="messaging",
            capability=Capability.SEND,
        ),
    }

    def plan(self, intent: Intent) -> ActionPlan:
        normalized = intent.normalized_intent
        proposal_factory = self._SUPPORTED_INTENTS.get(normalized)

        if proposal_factory is None:
            return ActionPlan(
                intent=intent,
                explanation="No executable proposal was generated for this intent.",
                status="unsupported",
            )

        proposal = proposal_factory()
        return ActionPlan(
            intent=intent,
            proposals=(proposal,),
            explanation="A proposal was generated; authorization and execution remain separate steps.",
            status="proposed",
        )

    def understand(self, raw_input: str) -> Intent:
        normalized = " ".join(raw_input.strip().lower().split())
        return Intent(raw_input=raw_input, normalized_intent=normalized)

    def plan_input(self, raw_input: str) -> ActionPlan:
        return self.plan(self.understand(raw_input))