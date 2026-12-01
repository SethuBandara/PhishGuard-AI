
import app.services.url_service as url_service


def test_analyze_url_with_valid_url():
    result = url_service.analyze_url(
        "https://example.com/login"
    )

    assert result["success"] is True
    assert result["normalized_url"] == (
        "https://example.com/login"
    )
    assert result["features"]["has_https"] == 1
    assert result["features"]["suspicious_keyword_count"] >= 1


def test_analyze_url_with_invalid_url():
    result = url_service.analyze_url(
        "ftp://example.com"
    )

    assert result["success"] is False
    assert "message" in result
    assert "normalized_url" not in result
    assert "features" not in result


def test_feature_extraction_receives_normalized_url(
    monkeypatch,
):
    expected_url = "https://example.com/"

    def fake_validate_url(url):
        return {
            "valid": True,
            "message": "URL format is valid.",
            "normalized_url": expected_url,
        }

    def fake_extract_features(url):
        assert url == expected_url
        return {"test_feature": 1}

    monkeypatch.setattr(
        url_service,
        "validate_url",
        fake_validate_url,
    )

    monkeypatch.setattr(
        url_service,
        "extract_url_features",
        fake_extract_features,
    )

    result = url_service.analyze_url(
        "example.com"
    )

    assert result["success"] is True
    assert result["normalized_url"] == expected_url
    assert result["features"] == {"test_feature": 1}


def test_invalid_url_skips_feature_extraction(
    monkeypatch,
):
    def fake_validate_url(url):
        return {
            "valid": False,
            "message": "Invalid URL.",
        }

    def unexpected_feature_extraction(url):
        raise AssertionError(
            "Feature extraction must not run for invalid URLs."
        )

    monkeypatch.setattr(
        url_service,
        "validate_url",
        fake_validate_url,
    )

    monkeypatch.setattr(
        url_service,
        "extract_url_features",
        unexpected_feature_extraction,
    )

    result = url_service.analyze_url(
        "invalid-input"
    )

    assert result["success"] is False
    assert result["message"] == "Invalid URL."
