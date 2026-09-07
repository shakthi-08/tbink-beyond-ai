from fastapi import APIRouter, HTTPException

from backend.app.skills.models import SkillDefinition
from backend.app.skills.registry import default_skill_registry
from backend.app.skills.tool_models import ToolDefinition


router = APIRouter(tags=["skills"])


@router.get("/skills", response_model=list[SkillDefinition])
def list_skills() -> list[SkillDefinition]:
    return list(default_skill_registry.list_skills())


@router.get("/skills/{skill_id}", response_model=SkillDefinition)
def get_skill(skill_id: str) -> SkillDefinition:
    skill = default_skill_registry.get_skill(skill_id)
    if skill is None:
        raise HTTPException(status_code=404, detail="Skill not found")
    return skill


@router.get("/tools", response_model=list[ToolDefinition])
def list_tools() -> list[ToolDefinition]:
    return list(default_skill_registry.list_tools())


@router.get("/tools/{tool_id}", response_model=ToolDefinition)
def get_tool(tool_id: str) -> ToolDefinition:
    tool = default_skill_registry.get_tool(tool_id)
    if tool is None:
        raise HTTPException(status_code=404, detail="Tool not found")
    return tool