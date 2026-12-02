from uuid import UUID

from fastapi import APIRouter, Header, HTTPException, Request

from app.schemas.scan import (
    HistoryResponse,
    ScanDetailResponse,
    ScanRequest,
    ScanResponse,
)
from app.services.url_service import analyze_url
from app.multilingual.messages import get_message
from app.services.scan_repository import (
    create_scan,
    delete_history,
    delete_scan,
    get_scan,
    list_history,
)


router = APIRouter(
    prefix="/api/v1",
    tags=["URL Scanning"]
)


def parse_anonymous_uuid(request: Request) -> UUID:
    value = None
    for header_name in (
        "x-anonymous-id",
        "x-browser-id",
        "x-anonymous-uuid",
    ):
        value = request.headers.get(header_name)
        if value:
            break

    if not value:
        raise HTTPException(
            status_code=422,
            detail="Anonymous browser UUID header is required.",
        )

    try:
        return UUID(value.strip())
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=422,
            detail="Anonymous browser UUID header must be a valid UUID.",
        )


def optional_anonymous_uuid(
    x_anonymous_id: str | None = Header(default=None, alias="X-Anonymous-ID"),
    request: Request | None = None,
) -> UUID | None:
    if not isinstance(x_anonymous_id, str):
        x_anonymous_id = None

    if request is not None:
        # Prefer the canonical header, but accept compatibility aliases.
        value = (
            x_anonymous_id
            if isinstance(x_anonymous_id, str)
            else request.headers.get("x-anonymous-id")
        )
        if not value:
            for header_name in ("x-browser-id", "x-anonymous-uuid"):
                value = request.headers.get(header_name)
                if value:
                    break
    else:
        value = x_anonymous_id

    if not value:
        return None

    try:
        return UUID(value.strip())
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=422,
            detail="Anonymous browser UUID header must be a valid UUID.",
        )


@router.post("/scan", response_model=ScanResponse)
def scan_url(
    request: ScanRequest,
    http_request: Request,
):

    result = analyze_url(request.url)

    if not result["success"]:
        raise HTTPException(
            status_code=400,
            detail=result["message"]
        )

    scan_id = None
    try:
        browser_uuid = optional_anonymous_uuid(request=http_request)
        if browser_uuid is not None:
            record = create_scan(
                browser_uuid=browser_uuid,
                original_url=request.url,
                normalized_url=result["normalized_url"],
                language=request.language,
                features=result["features"],
            )
            scan_id = record["scan_id"]
    except HTTPException:
        raise

    return {
        "success": True,
        "message": get_message(
            request.language,
            "scan_success",
        ),
        "scan_id": scan_id,
        "normalized_url": result["normalized_url"],
        "features": result["features"]
    }


@router.get("/scan/{scan_id}", response_model=ScanDetailResponse)
def get_scan_record(
    scan_id: UUID,
    http_request: Request,
):
    browser_uuid = parse_anonymous_uuid(http_request)
    record = get_scan(browser_uuid, scan_id)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail="Scan record was not found.",
        )
    return {"success": True, **record}


@router.get("/history", response_model=HistoryResponse)
def get_history(
    http_request: Request,
    search: str | None = None,
    q: str | None = None,
):
    browser_uuid = parse_anonymous_uuid(http_request)
    query = search if search is not None else q
    records = list_history(browser_uuid, query)
    return {
        "success": True,
        "count": len(records),
        "total": len(records),
        "history": records,
        "items": records,
    }


@router.delete("/history/{scan_id}")
def delete_history_record(
    scan_id: UUID,
    http_request: Request,
):
    browser_uuid = parse_anonymous_uuid(http_request)
    deleted = delete_scan(browser_uuid, scan_id)
    if not deleted:
        raise HTTPException(
            status_code=404,
            detail="Scan record was not found.",
        )
    return {
        "success": True,
        "message": "Scan record deleted.",
        "scan_id": scan_id,
    }


@router.delete("/history")
def clear_history(http_request: Request):
    browser_uuid = parse_anonymous_uuid(http_request)
    deleted_count = delete_history(browser_uuid)
    return {
        "success": True,
        "message": "Scan history deleted.",
        "deleted_count": deleted_count,
    }
