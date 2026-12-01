from fastapi import APIRouter, HTTPException

from app.schemas.scan import ScanRequest, ScanResponse
from app.services.url_service import analyze_url
from app.multilingual.messages import get_message


router = APIRouter(
    prefix="/api/v1",
    tags=["URL Scanning"]
)


@router.post("/scan", response_model=ScanResponse)
def scan_url(request: ScanRequest):

    result = analyze_url(request.url)

    if not result["success"]:
        raise HTTPException(
            status_code=400,
            detail=result["message"]
        )

    return {
        "success": True,
        "message": get_message(
            request.language,
            "scan_success",
        ),
        "normalized_url": result["normalized_url"],
        "features": result["features"]
    }