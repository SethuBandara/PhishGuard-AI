
from app.url_analysis.features import extract_url_features


def test_detect_url_shortener():
    features = extract_url_features("https://bit.ly/abc123")

    assert features["has_url_shortener"] == 1


def test_detect_non_standard_port():
    features = extract_url_features(
        "https://example.com:8443/login"
    )

    assert features["has_non_standard_port"] == 1
    assert features["port_number"] == 8443


def test_detect_default_https_port():
    features = extract_url_features(
        "https://example.com/login"
    )

    assert features["has_non_standard_port"] == 0


def test_detect_encoded_characters():
    features = extract_url_features(
        "https://example.com/path%20name"
    )

    assert features["has_encoded_characters"] == 1
    assert features["encoded_character_count"] == 1


def test_count_path_depth():
    features = extract_url_features(
        "https://example.com/account/login/verify"
    )

    assert features["path_depth"] == 3


def test_detect_query_and_fragment():
    features = extract_url_features(
        "https://example.com/login?user=123#section"
    )

    assert features["has_query"] == 1
    assert features["has_fragment"] == 1


def test_count_multiple_subdomains():
    features = extract_url_features(
        "https://one.two.example.com/login"
    )

    assert features["subdomain_count"] == 2


def test_detect_hostname_digits_and_hyphens():
    features = extract_url_features(
        "https://secure123-example.com/login"
    )

    assert features["hostname_has_digits"] == 1
    assert features["hostname_has_hyphen"] == 1

