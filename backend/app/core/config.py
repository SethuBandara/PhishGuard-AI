
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Central application configuration."""

    app_name: str = "PhishGuard AI"
    app_version: str = "1.0.0"
    debug: bool = False

    cors_origins: str = (
        "http://localhost:5173,"
        "http://127.0.0.1:5173"
    )

    log_level: str = "INFO"
    max_url_length: int = Field(default=2048, gt=0)
    database_path: str = str(BACKEND_ROOT / "phishguard.db")

    model_config = SettingsConfigDict(
        env_file=BACKEND_ROOT / ".env",
        env_file_encoding="utf-8",
        env_prefix="PHISHGUARD_",
        case_sensitive=False,
        extra="ignore",
    )

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        """Ensure the logging level is supported."""

        normalized = value.strip().upper()

        allowed_levels = {
            "DEBUG",
            "INFO",
            "WARNING",
            "ERROR",
            "CRITICAL",
        }

        if normalized not in allowed_levels:
            raise ValueError(
                "Invalid log level. Choose DEBUG, INFO, "
                "WARNING, ERROR, or CRITICAL."
            )

        return normalized

    @field_validator("cors_origins")
    @classmethod
    def validate_cors_origins(cls, value: str) -> str:
        """Validate configured frontend origins."""

        origins = [
            origin.strip()
            for origin in value.split(",")
            if origin.strip()
        ]

        for origin in origins:
            if origin == "*":
                raise ValueError(
                    "Wildcard CORS origins are not allowed."
                )

            try:
                parsed = urlsplit(origin)

                if (
                    parsed.scheme.lower() not in {"http", "https"}
                    or not parsed.netloc
                    or not parsed.hostname
                    or parsed.username is not None
                    or parsed.password is not None
                    or parsed.path
                    or parsed.query
                    or parsed.fragment
                    or any(char.isspace() for char in origin)
                ):
                    raise ValueError(
                        f"Invalid CORS origin: {origin}"
                    )

                # Accessing port validates its numeric range.
                _ = parsed.port

            except ValueError as exc:
                raise ValueError(
                    f"Invalid CORS origin: {origin}"
                ) from exc

        return value

    @property
    def allowed_origins(self) -> list[str]:
        """Convert comma-separated origins into a list."""

        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""

    return Settings()


settings = get_settings()
