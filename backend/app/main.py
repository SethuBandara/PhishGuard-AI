
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes.scan import router as scan_router
from app.core.config import settings
from app.core.logging_config import configure_logging
from app.core.exception_handlers import register_exception_handlers


configure_logging()

app = FastAPI(
    title=settings.app_name,
    description=(
        "Trilingual AI-powered phishing URL detection "
        "and explainable risk assessment system"
    ),
    version=settings.app_version,
    debug=settings.debug,
)

register_exception_handlers(app)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "Authorization",
        "X-Anonymous-ID",
        "X-Browser-ID",
        "X-Anonymous-UUID",
    ],
)


@app.get("/")
def root():
    return {
        "message": "Welcome to PhishGuard AI Backend"
    }


@app.get("/api/v1/health")
def health_check():
    return {
        "status": "healthy",
        "application": settings.app_name,
        "version": settings.app_version,
    }


app.include_router(scan_router)
