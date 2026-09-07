from fastapi import APIRouter

from backend.app.intelligence.orchestrator import (
    OrchestrationRequest,
    OrchestrationResult,
    Orchestrator,
)


router = APIRouter(tags=["orchestration"])
orchestrator = Orchestrator()


@router.post("/orchestrate", response_model=OrchestrationResult)
def orchestrate(request: OrchestrationRequest) -> OrchestrationResult:
    return orchestrator.orchestrate(
        request.input,
        request.authority_context,
        request.expected_outcome,
        request.observed_outcome,
    )