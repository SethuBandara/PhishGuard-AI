
import pytest

from app.url_analysis.features import extract_url_features
from app.services.url_service import analyze_url
from app.url_analysis.features import (
    FEATURE_NAMES,
    extract_url_features,
)


EXPECTED_FEATURES = {
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_at_symbols",
    "num_question_marks",
    "num_equal_signs",
    "num_ampersands",
    "num_percent_symbols",
    "digit_count",
    "digit_ratio",
    "special_character_count",
    "has_ip_address",
    "has_https",
    "subdomain_count",
    "has_punycode",
    "suspicious_keyword_count",
    "has_url_shortener",
    "has_non_standard_port",
    "port_number",
    "has_encoded_characters",
    "encoded_character_count",
    "path_depth",
    "has_query",
    "has_fragment",
    "hostname_has_digits",
    "hostname_has_hyphen",
}


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "http://example.com/login",
        "https://192.168.1.1/login",
        "https://[2001:db8::1]/login",
        "https://xn--bcher-kva.de/",
        "https://one.two.example.com/path?a=1#section",
        "https://example.com:8443/login",
        "https://bit.ly/abc123",
    ],
)
def test_feature_schema_is_consistent(url):
    features = extract_url_features(url)

    assert set(features.keys()) == EXPECTED_FEATURES


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "https://192.168.1.1/login",
        "https://[2001:db8::1]/login",
        "https://example.com:8443/login",
    ],
)
def test_all_features_are_numeric(url):
    features = extract_url_features(url)

    for value in features.values():
        assert type(value) in (int, float)


def test_digit_ratio_is_float():
    features = extract_url_features(
        "https://example.com/login123"
    )

    assert isinstance(features["digit_ratio"], float)


def test_url_shortener_subdomain_detection():
    features = extract_url_features(
        "https://sub.bit.ly/example"
    )

    assert features["has_url_shortener"] == 1


def test_url_shortener_spoofing_protection():
    features = extract_url_features(
        "https://bit.ly.example.com/login"
    )

    assert features["has_url_shortener"] == 0


def test_service_returns_consistent_feature_schema():
    result = analyze_url("https://example.com/login")

    assert result["success"] is True
    assert set(result["features"].keys()) == EXPECTED_FEATURES

def test_feature_order_matches_canonical_schema():
    url = "https://example.com/login"

    features = extract_url_features(url)

    assert tuple(features.keys()) == FEATURE_NAMES


def test_feature_count_and_numeric_types_for_standard_url():
    url = "https://example.com/login"

    features = extract_url_features(url)

    assert len(features) == 30
    assert all(
        type(value) in (int, float)
        for value in features.values()
    )