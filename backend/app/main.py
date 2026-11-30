
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes.scan import router as scan_router

app = FastAPI(
    title="PhishGuard AI",
    description=(
        "Trilingual AI-powered phishing URL detection "
        "and explainable risk assessment system"
    ),
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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
        "application": "PhishGuard AI",
        "version": "1.0.0"
    }


# Register URL scanning routes
app.include_router(scan_router)
