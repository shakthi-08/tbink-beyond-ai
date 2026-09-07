from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.routes.intents import router as intents_router
from backend.app.api.routes.audit import router as audit_router
from backend.app.api.routes.execution import router as execution_router
from backend.app.api.routes.orchestration import router as orchestration_router
from backend.app.api.routes.security import router as security_router
from backend.app.api.routes.skills import router as skills_router
from backend.app.api.routes.verification import router as verification_router
from backend.app.config.settings import get_settings


settings = get_settings()

app = FastAPI(title=settings.app_name, version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(security_router)
app.include_router(intents_router)
app.include_router(orchestration_router)
app.include_router(verification_router)
app.include_router(audit_router)
app.include_router(execution_router)
app.include_router(skills_router)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}