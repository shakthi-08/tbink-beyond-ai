from fastapi.testclient import TestClient

from backend.app.intelligence.models import ActionPlan, Intent
from backend.app.intelligence.planner import Planner
from backend.app.main import app
from backend.app.security.core import SecurityCore
from backend.app.security.models import ActionProposal, SecurityDecision
from backend.app.security.permissions import AuthorityContext, Capability, Permission
from backend.app.security.risk import RiskLevel


client = TestClient(app)
planner = Planner()


def test_check_weather_produces_low_risk_weather_proposal() -> None:
    plan = planner.plan_input("check weather")

    proposal = plan.proposals[0]
    assert proposal.risk_level is RiskLevel.LOW
    assert proposal.target == "weather"
    assert proposal.requested_capability is Capability.READ


def test_read_calendar_produces_low_risk_calendar_proposal() -> None:
    plan = planner.plan_input("read calendar")

    proposal = plan.proposals[0]
    assert proposal.risk_level is RiskLevel.LOW
    assert proposal.target == "calendar"
    assert proposal.requested_capability is Capability.READ


def test_create_file_produces_medium_risk_proposal() -> None:
    proposal = planner.plan_input("create file").proposals[0]

    assert proposal.risk_level is RiskLevel.MEDIUM
    assert proposal.target == "workspace"
    assert proposal.requested_capability is Capability.CREATE


def test_send_message_produces_high_risk_proposal() -> None:
    proposal = planner.plan_input("send message").proposals[0]

    assert proposal.risk_level is RiskLevel.HIGH
    assert proposal.target == "messaging"
    assert proposal.requested_capability is Capability.SEND


def test_unknown_intent_produces_no_executable_proposal() -> None:
    plan = planner.plan_input("book a flight")

    assert plan.proposals == ()
    assert plan.status == "unsupported"


def test_planner_does_not_execute_actions() -> None:
    plan = planner.plan_input("send message")

    assert plan.status == "proposed"
    assert not hasattr(plan, "execute")


def test_planner_does_not_grant_permissions() -> None:
    plan = planner.plan_input("read calendar")

    assert not hasattr(plan, "authority")
    assert not hasattr(plan, "permissions")


def test_planner_does_not_modify_authority_context() -> None:
    authority = AuthorityContext(
        permissions=[Permission(capability=Capability.READ, target="calendar")]
    )
    before = authority.model_dump()

    planner.plan_input("read calendar")

    assert authority.model_dump() == before


def test_action_plan_reuses_security_action_proposal() -> None:
    plan = planner.plan_input("check weather")

    assert isinstance(plan, ActionPlan)
    assert isinstance(plan.intent, Intent)
    assert isinstance(plan.proposals[0], ActionProposal)


def test_planner_does_not_bypass_security_core() -> None:
    plan = planner.plan_input("read calendar")
    proposal = plan.proposals[0]

    assert plan.status == "proposed"
    assert SecurityCore().evaluate(
        proposal,
        AuthorityContext(
            permissions=[Permission(capability=Capability.READ, target="calendar")]
        ),
    ).decision is SecurityDecision.ALLOW


def test_plan_endpoint_returns_supported_and_unsupported_results() -> None:
    supported = client.post("/intents/plan", json={"input": "check weather"})
    unsupported = client.post("/intents/plan", json={"input": "book a flight"})

    assert supported.status_code == 200
    assert supported.json()["intent"]["normalized_intent"] == "check weather"
    assert supported.json()["proposals"][0]["target"] == "weather"
    assert unsupported.status_code == 200
    assert unsupported.json()["proposals"] == []
    assert unsupported.json()["status"] == "unsupported"