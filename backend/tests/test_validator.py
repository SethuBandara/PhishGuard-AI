
from app.url_analysis.validator import validate_url


def test_valid_https_url():
    result = validate_url("https://example.com")
    assert result["valid"] is True


def test_url_without_scheme():
    result = validate_url("example.com")
    assert result["valid"] is True
    assert result["normalized_url"].startswith("https://")


def test_empty_url():
    result = validate_url("")
    assert result["valid"] is False


def test_invalid_scheme():
    result = validate_url("ftp://example.com")
    assert result["valid"] is False


def test_url_with_whitespace():
    result = validate_url("https://example .com")
    assert result["valid"] is False
