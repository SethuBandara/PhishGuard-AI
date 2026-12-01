
from typing import Any, Literal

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
    normalized_url: str | None = None
    features: dict[str, Any] | None = None
