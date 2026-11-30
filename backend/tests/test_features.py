
from app.url_analysis.features import extract_url_features


def test_extract_url_features():
    url = "https://www.example.com/login"

    features = extract_url_features(url)

    assert features["url_length"] == len(url)
    assert features["has_https"] == 1
    assert features["hostname_length"] > 0
    assert features["path_length"] > 0
    assert features["suspicious_keyword_count"] >= 1


def test_ip_address_detection():
    url = "http://192.168.1.1/login"

    features = extract_url_features(url)

    assert features["has_ip_address"] == 1


def test_digit_count():
    url = "https://example123.com"

    features = extract_url_features(url)

    assert features["digit_count"] == 3


def test_http_detection():
    url = "http://example.com"

    features = extract_url_features(url)

    assert features["has_https"] == 0
