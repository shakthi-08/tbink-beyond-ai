from fastapi import APIRouter

from backend.app.verification.models import VerificationRecord, VerificationRequest
from backend.app.verification.verifier import Verifier


router = APIRouter(tags=["verification"])
verifier = Verifier()


@router.post("/verify", response_model=VerificationRecord)
def verify(request: VerificationRequest) -> VerificationRecord:
    return verifier.verify(request.expected_outcome, request.observed_outcome)