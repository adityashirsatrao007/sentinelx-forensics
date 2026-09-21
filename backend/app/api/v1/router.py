"""Top-level API router for SentinelX Forensics v1.

Aggregates all sub-routers and exposes them under /api/v1.
"""

from fastapi import APIRouter

from app.api.v1.analyze import router as analyze_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.reports import router as reports_router

api_router = APIRouter()

api_router.include_router(analyze_router, prefix="/analyze", tags=["Analysis"])
api_router.include_router(reports_router, prefix="/reports", tags=["Reports"])
api_router.include_router(dashboard_router, prefix="/dashboard", tags=["Dashboard"])


@api_router.get("/auth/token", tags=["Auth"], include_in_schema=False)
async def placeholder_auth() -> dict:
    """Placeholder authentication endpoint — to be implemented."""
    return {"message": "Auth not yet implemented"}


@api_router.post("/auth/register", tags=["Auth"], include_in_schema=False)
async def placeholder_register() -> dict:
    """Placeholder registration endpoint — to be implemented."""
    return {"message": "Registration not yet implemented"}
