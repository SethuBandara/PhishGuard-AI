
from typing import Any, Dict

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    url: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="URL submitted for phishing analysis"
    )

    language: str = Field(
        default="en",
        pattern="^(en|si|ta)$",
        description="Preferred response language"
    )


class ScanResponse(BaseModel):
    success: bool
    message: str
    normalized_url: str | None = None
    features: Dict[str, Any] | None = None
