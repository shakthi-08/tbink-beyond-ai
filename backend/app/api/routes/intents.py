from fastapi import APIRouter

from backend.app.intelligence.models import ActionPlan, IntentPlanRequest
from backend.app.intelligence.planner import Planner


router = APIRouter(prefix="/intents", tags=["intents"])
planner = Planner()


@router.post("/plan", response_model=ActionPlan)
def plan_intent(request: IntentPlanRequest) -> ActionPlan:
    return planner.plan_input(request.input)