import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from backend.app.main import app
from backend.app.security.core import SecurityCore
from backend.app.security.models import ActionProposal, SecurityDecision
from backend.app.security.permissions import AuthorityContext, Capability, Permission
from backend.app.security.risk import RiskLevel
from backend.app.skills.models import SkillDefinition
from backend.app.skills.registry import SkillRegistry, create_default_registry
from backend.app.skills.tool_models import ToolDefinition


client = TestClient(app)


def skill(skill_id: str = "test-skill", risk_level: RiskLevel = RiskLevel.LOW) -> SkillDefinition:
    return SkillDefinition(
        skill_id=skill_id,
        name="Test Skill",
        description="Metadata only",
        version="1.0.0",
        required_capability=Capability.READ,
        target="test-target",
        risk_level=risk_level,
    )


def tool(tool_id: str = "test-tool", skill_id: str = "test-skill") -> ToolDefinition:
    return ToolDefinition(
        tool_id=tool_id,
        name="Test Tool",
        description="Metadata only",
        version="1.0.0",
        skill_id=skill_id,
        capability=Capability.READ,
        target="test-target",
    )


def test_skill_registration_retrieval_and_listing() -> None:
    registry = SkillRegistry()
    registered = registry.register_skill(skill())

    assert registry.get_skill("test-skill") == registered
    assert registry.list_skills() == (registered,)


def test_duplicate_skill_registration_is_rejected() -> None:
    registry = SkillRegistry([skill()])

    with pytest.raises(ValueError):
        registry.register_skill(skill())


def test_tool_registration_retrieval_and_listing() -> None:
    registry = SkillRegistry([skill()])
    registered = registry.register_tool(tool())

    assert registry.get_tool("test-tool") == registered
    assert registry.list_tools() == (registered,)


def test_duplicate_tool_registration_is_rejected() -> None:
    registry = SkillRegistry([skill()])
    registry.register_tool(tool())

    with pytest.raises(ValueError):
        registry.register_tool(tool())


def test_tool_referencing_unknown_skill_is_rejected() -> None:
    with pytest.raises(ValueError):
        SkillRegistry().register_tool(tool(skill_id="missing-skill"))


def test_disabled_skill_is_represented_and_can_be_reenabled() -> None:
    registry = SkillRegistry([skill()])

    disabled = registry.disable_skill("test-skill")
    enabled = registry.enable_skill("test-skill")

    assert disabled.enabled is False
    assert registry.get_skill("test-skill") == enabled
    assert enabled.enabled is True


def test_registry_models_are_immutable() -> None:
    registered = skill()

    with pytest.raises((TypeError, ValidationError)):
        registered.enabled = False


def test_registry_cannot_grant_permissions_or_modify_authority() -> None:
    registry = SkillRegistry([skill()])
    authority = AuthorityContext()
    before = authority.model_dump()

    registry.register_tool(tool())

    assert authority.model_dump() == before
    assert not hasattr(registry, "grant_permission")
    assert not hasattr(registry, "permissions")


def test_registry_cannot_execute_tools_and_tool_has_no_callable() -> None:
    registry = SkillRegistry([skill()])
    registered = registry.register_tool(tool())

    assert not hasattr(registry, "execute")
    assert not hasattr(registered, "execute")
    assert not hasattr(registered, "callable")


def test_registered_low_skill_without_permission_is_denied() -> None:
    registered = create_default_registry().get_skill("weather-reader")
    assert registered is not None
    action = ActionProposal(
        action_name="check_weather",
        risk_level=registered.risk_level,
        target=registered.target,
        requested_capability=registered.required_capability,
    )

    result = SecurityCore().evaluate(action, AuthorityContext())

    assert result.decision is SecurityDecision.DENY


def test_registered_high_skill_with_permission_requires_confirmation() -> None:
    registered = create_default_registry().get_skill("messaging")
    assert registered is not None
    action = ActionProposal(
        action_name="send_message",
        risk_level=registered.risk_level,
        target=registered.target,
        requested_capability=registered.required_capability,
    )
    authority = AuthorityContext(
        permissions=[Permission(capability=Capability.SEND, target="messaging")]
    )

    result = SecurityCore().evaluate(action, authority)

    assert result.decision is SecurityDecision.REQUIRE_CONFIRMATION


def test_registered_critical_capability_does_not_bypass_security_core() -> None:
    critical = skill("critical-skill", RiskLevel.CRITICAL).model_copy(
        update={"required_capability": Capability.DELETE}
    )
    action = ActionProposal(
        action_name="critical_action",
        risk_level=critical.risk_level,
        target=critical.target,
        requested_capability=critical.required_capability,
    )
    authority = AuthorityContext(
        permissions=[Permission(capability=Capability.DELETE, target="test-target")]
    )

    result = SecurityCore().evaluate(action, authority)

    assert result.decision is SecurityDecision.DENY


def test_discovery_api_exposes_builtins_and_is_read_only() -> None:
    skills = client.get("/skills")
    weather = client.get("/skills/weather-reader")
    tools = client.get("/tools")

    assert skills.status_code == 200
    assert {item["skill_id"] for item in skills.json()} == {
        "weather-reader",
        "calendar-reader",
        "workspace-file-creator",
        "messaging",
    }
    assert weather.status_code == 200
    assert tools.status_code == 200
    assert {item["tool_id"] for item in tools.json()} == {
        "weather-reader-demo",
        "calendar-reader-demo",
        "workspace-file-creator-demo",
        "messaging-demo",
    }
    assert client.post("/skills", json=skill().model_dump(mode="json")).status_code == 405