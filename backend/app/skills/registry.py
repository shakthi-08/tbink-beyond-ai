from collections.abc import Iterable

from backend.app.security.permissions import Capability
from backend.app.security.risk import RiskLevel
from backend.app.skills.models import SkillDefinition
from backend.app.skills.tool_models import ToolDefinition


class SkillRegistry:
    """In-memory metadata registry with no authority or execution behavior."""

    def __init__(self, skills: Iterable[SkillDefinition] = ()) -> None:
        self._skills: dict[str, SkillDefinition] = {}
        self._tools: dict[str, ToolDefinition] = {}
        for skill in skills:
            self.register_skill(skill)

    def register_skill(self, skill: SkillDefinition) -> SkillDefinition:
        if skill.skill_id in self._skills:
            raise ValueError(f"Skill already registered: {skill.skill_id}")
        self._skills[skill.skill_id] = skill
        return skill

    def get_skill(self, skill_id: str) -> SkillDefinition | None:
        return self._skills.get(skill_id)

    def list_skills(self) -> tuple[SkillDefinition, ...]:
        return tuple(self._skills.values())

    def set_skill_enabled(self, skill_id: str, enabled: bool) -> SkillDefinition:
        skill = self._require_skill(skill_id)
        updated = skill.model_copy(update={"enabled": enabled})
        self._skills[skill_id] = updated
        return updated

    def enable_skill(self, skill_id: str) -> SkillDefinition:
        return self.set_skill_enabled(skill_id, True)

    def disable_skill(self, skill_id: str) -> SkillDefinition:
        return self.set_skill_enabled(skill_id, False)

    def register_tool(self, tool: ToolDefinition) -> ToolDefinition:
        if tool.tool_id in self._tools:
            raise ValueError(f"Tool already registered: {tool.tool_id}")
        if tool.skill_id not in self._skills:
            raise ValueError(f"Unknown skill for tool: {tool.skill_id}")
        self._tools[tool.tool_id] = tool
        return tool

    def get_tool(self, tool_id: str) -> ToolDefinition | None:
        return self._tools.get(tool_id)

    def list_tools(self) -> tuple[ToolDefinition, ...]:
        return tuple(self._tools.values())

    def find_tool(self, capability: Capability, target: str) -> ToolDefinition | None:
        return next(
            (
                tool
                for tool in self._tools.values()
                if tool.capability is capability and tool.target == target
            ),
            None,
        )

    def _require_skill(self, skill_id: str) -> SkillDefinition:
        skill = self.get_skill(skill_id)
        if skill is None:
            raise KeyError(f"Unknown skill: {skill_id}")
        return skill


def create_default_registry() -> SkillRegistry:
    registry = SkillRegistry(
        [
            SkillDefinition(
                skill_id="weather-reader",
                name="Weather Reader",
                description="Metadata for reading weather information.",
                version="1.0.0",
                required_capability=Capability.READ,
                target="weather",
                risk_level=RiskLevel.LOW,
            ),
            SkillDefinition(
                skill_id="calendar-reader",
                name="Calendar Reader",
                description="Metadata for reading calendar information.",
                version="1.0.0",
                required_capability=Capability.READ,
                target="calendar",
                risk_level=RiskLevel.LOW,
            ),
            SkillDefinition(
                skill_id="workspace-file-creator",
                name="Workspace File Creator",
                description="Metadata for proposing workspace file creation.",
                version="1.0.0",
                required_capability=Capability.CREATE,
                target="workspace",
                risk_level=RiskLevel.MEDIUM,
            ),
            SkillDefinition(
                skill_id="messaging",
                name="Messaging",
                description="Metadata for proposing messaging actions.",
                version="1.0.0",
                required_capability=Capability.SEND,
                target="messaging",
                risk_level=RiskLevel.HIGH,
            ),
        ]
    )
    for tool in (
        ToolDefinition(
            tool_id="weather-reader-demo",
            name="Weather Reader Demo",
            description="Deterministic local weather demonstration metadata.",
            version="1.0.0",
            skill_id="weather-reader",
            capability=Capability.READ,
            target="weather",
        ),
        ToolDefinition(
            tool_id="calendar-reader-demo",
            name="Calendar Reader Demo",
            description="Deterministic local calendar demonstration metadata.",
            version="1.0.0",
            skill_id="calendar-reader",
            capability=Capability.READ,
            target="calendar",
        ),
        ToolDefinition(
            tool_id="workspace-file-creator-demo",
            name="Workspace File Creator Demo",
            description="Deterministic simulated workspace creation metadata.",
            version="1.0.0",
            skill_id="workspace-file-creator",
            capability=Capability.CREATE,
            target="workspace",
        ),
        ToolDefinition(
            tool_id="messaging-demo",
            name="Messaging Demo",
            description="Deterministic simulated messaging metadata.",
            version="1.0.0",
            skill_id="messaging",
            capability=Capability.SEND,
            target="messaging",
        ),
    ):
        registry.register_tool(tool)
    return registry


default_skill_registry = create_default_registry()