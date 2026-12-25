from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from app.core.config import get_settings
from app.core.db import init_db
from app.core.security import OriginCheckMiddleware, SecurityHeadersMiddleware
from app.modules.alerts import worker as alerts_worker
from app.modules.alerts.routes import router as alerts_router, validate_quota_keys
from app.modules.audit.routes import router as audit_router
from app.modules.auth.routes import router as auth_router
from app.modules.auth.passkeys import router as passkeys_router
from app.modules.auth.recovery import router as recovery_router
from app.modules.codeguard.routes import router as codeguard_router
from app.modules.scamcheck.routes import router as scamcheck_router
from app.modules.sitescan.routes import router as sites_router
from app.modules.vault.emergency import router as emergency_router
from app.modules.vault.family import router as family_router
from app.modules.vault.health import router as health_router
from app.modules.vault.health import score_router
from app.modules.vault.routes import router as vault_router

settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI):
    validate_quota_keys()
    init_db()
    stop = alerts_worker.start()
    yield
    if stop:
        stop.set()


app = FastAPI(
    title="Aegis API",
    version="0.1.0",
    lifespan=lifespan,
    # Don't publish interactive docs in production.
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None,
    openapi_url=None if settings.is_production else "/openapi.json",
)

# Order: last added runs first.
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(OriginCheckMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type"],
)
if settings.is_production:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[settings.rp_id, f"api.{settings.rp_id}"])

app.include_router(auth_router)
app.include_router(recovery_router)
app.include_router(passkeys_router)
app.include_router(scamcheck_router)
app.include_router(audit_router)
app.include_router(vault_router)
app.include_router(family_router)
app.include_router(emergency_router)
app.include_router(health_router)
app.include_router(score_router)
app.include_router(sites_router)
app.include_router(codeguard_router)
app.include_router(alerts_router)


@app.get("/api/health")
def health():
    return {"status": "ok"}
