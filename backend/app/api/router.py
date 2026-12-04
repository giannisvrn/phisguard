"""API router assembly."""

from fastapi import APIRouter

from app.api.routes import admin, auth, dashboard, emails, incidents, intel, reports

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(emails.router)
api_router.include_router(incidents.router)
api_router.include_router(intel.router)
api_router.include_router(reports.router)
api_router.include_router(dashboard.router)
api_router.include_router(admin.router)
