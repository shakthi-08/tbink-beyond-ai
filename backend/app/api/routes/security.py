from fastapi import APIRouter

from backend.app.security.core import SecurityCore
from backend.app.security.models import ActionProposal, SecurityEvaluation


router = APIRouter(prefix="/security", tags=["security"])
security_core = SecurityCore()


@router.post("/evaluate", response_model=SecurityEvaluation)
def evaluate_action(action: ActionProposal) -> SecurityEvaluation:
    return security_core.evaluate(action)