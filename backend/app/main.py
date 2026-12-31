"""
main.py

ANISAS — Advanced Network Intelligence & Security Analysis System.

FastAPI application entry point.

Architecture:
  Routes are registered via APIRouter objects defined in api/v1/.
  No business logic lives in this file.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
import os

from app.core.config import settings
from app.core.logger import get_logger
from app.api.v1.asn import router as asn_router
from app.api.v1.ai import router as ai_router
from app.api.v1.scan import router as scan_router
from app.api.v1.iot import router as iot_router
from app.api.v1.wireless import router as wireless_router

logger = get_logger(__name__)

# ── FastAPI application ───────────────────────────────────────────────────────
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=settings.APP_DESCRIPTION,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# ── Enable CORS for frontend dashboard ─────────────────────────────────────────
# Only the origins in settings.CORS_ORIGINS may call the API from a browser,
# so a random website you visit can't start scans through it.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

# ── Register module routers ───────────────────────────────────────────────────
app.include_router(asn_router, prefix=settings.API_V1_PREFIX)
app.include_router(ai_router, prefix=settings.API_V1_PREFIX)
app.include_router(scan_router, prefix=settings.API_V1_PREFIX)
app.include_router(iot_router, prefix=settings.API_V1_PREFIX)
app.include_router(wireless_router, prefix=settings.API_V1_PREFIX)

# ── Mount Frontend Static Dashboard ───────────────────────────────────────────
frontend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "frontend"))
if os.path.exists(frontend_dir):
    app.mount("/dashboard", StaticFiles(directory=frontend_dir, html=True), name="dashboard")
    app.mount("/static", StaticFiles(directory=frontend_dir), name="static")


# ── Health check ─────────────────────────────────────────────────────────────
@app.get("/", tags=["Health"], summary="Health check")
def health_check() -> dict:
    """Returns application status and version."""
    return {
        "success": True,
        "message": f"Welcome to {settings.APP_NAME}",
        "version": settings.APP_VERSION,
    }


logger.info("%s v%s started.", settings.APP_NAME, settings.APP_VERSION)