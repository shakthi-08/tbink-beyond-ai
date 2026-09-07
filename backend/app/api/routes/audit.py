from fastapi import APIRouter

from backend.app.audit.models import AuditRecord
from backend.app.audit.service import default_audit_service


router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=list[AuditRecord])
def list_audit_records() -> list[AuditRecord]:
    return list(default_audit_service.records)