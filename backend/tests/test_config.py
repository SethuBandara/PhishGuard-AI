
import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_default_configuration():
    settings = Settings(_env_file=None)

    assert settings.app_name == "PhishGuard AI"
    assert settings.app_version == "1.0.0"
    assert settings.debug is False
    assert settings.log_level == "INFO"
    assert settings.max_url_length == 2048


def test_allowed_origins_parsing():
    settings = Settings(
        _env_file=None,
        cors_origins=(
            "http://localhost:5173, "
            "http://127.0.0.1:5173"
        ),
    )

    assert settings.allowed_origins == [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]


def test_empty_cors_origins():
    settings = Settings(
        _env_file=None,
        cors_origins="",
    )

    assert settings.allowed_origins == []


def test_debug_environment_value():
    settings = Settings(
        _env_file=None,
        debug=True,
    )

    assert settings.debug is True


def test_custom_max_url_length():
    settings = Settings(
        _env_file=None,
        max_url_length=4096,
    )

    assert settings.max_url_length == 4096


def test_log_level_is_normalized():
    settings = Settings(
        _env_file=None,
        log_level="warning",
    )

    assert settings.log_level == "WARNING"


def test_invalid_log_level_is_rejected():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            log_level="INVALID",
        )


def test_non_positive_max_url_length_is_rejected():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            max_url_length=0,
        )


@pytest.mark.parametrize(
    "origin",
    [
        "*",
        "ftp://example.com",
        "https://example.com/path",
        "https://user:password@example.com",
        "https://example.com:99999",
    ],
)
def test_invalid_cors_origins_are_rejected(origin):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            cors_origins=origin,
        )

