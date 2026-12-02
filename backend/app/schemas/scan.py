
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import settings


class ScanRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )

    url: str = Field(
        ...,
        min_length=1,
        max_length=settings.max_url_length,
        description="URL submitted for phishing analysis",
    )

    language: Literal["en", "si", "ta"] = Field(
        default="en",
        description="Preferred response language",
    )


class ScanResponse(BaseModel):
    success: bool
    message: str
    scan_id: UUID | None = None
    normalized_url: str | None = None
    features: dict[str, Any] | None = None


class ScanRecord(BaseModel):
    scan_id: UUID
    normalized_url: str
    features: dict[str, Any]
    language: Literal["en", "si", "ta"]
    created_at: str


class ScanDetailResponse(ScanRecord):
    success: bool = True


class HistoryResponse(BaseModel):
    success: bool = True
    count: int
    total: int
    history: list[ScanRecord]
    items: list[ScanRecord]
