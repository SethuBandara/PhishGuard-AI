import pytest

from app.url_analysis.validator import validate_url

def test_reject_empty_explicit_port():
    result = validate_url("https://example.com:")

    assert result["valid"] is False


def test_reject_multiple_trailing_dots():
    result = validate_url("https://example.com..")

    assert result["valid"] is False


def test_accept_single_trailing_root_dot():
    result = validate_url("https://example.com.")

    assert result["valid"] is True
    assert result["normalized_url"] == "https://example.com/"


def test_reject_invalid_ipv6():
    result = validate_url("https://[2001:db8::xyz]/")

    assert result["valid"] is False


def test_reject_unbracketed_ipv6():
    result = validate_url("https://2001:db8::1/")

    assert result["valid"] is False


def test_reject_unsupported_scheme():
    result = validate_url("javascript:alert(1)")

    assert result["valid"] is False


def test_reject_malformed_http_scheme():
    result = validate_url("https:example.com")

    assert result["valid"] is False


def test_accept_hostname_with_nonstandard_port_without_scheme():
    result = validate_url("example.com:8080")

    assert result["valid"] is True
    assert result["normalized_url"] == "https://example.com:8080/"


def test_reject_port_above_maximum():
    result = validate_url("https://example.com:65536")

    assert result["valid"] is False


def test_accept_port_zero():
    result = validate_url("https://example.com:0")

    assert result["valid"] is True


def test_reject_unicode_control_character():
    result = validate_url("https://example.com/\x85")

    assert result["valid"] is False


def test_reject_invalid_hostname_characters():
    result = validate_url("https://example!.com")

    assert result["valid"] is False

def test_accept_localhost_with_port():
    result = validate_url("localhost:8080")

    assert result["valid"] is True
    assert result["normalized_url"] == "https://localhost:8080/"


def test_reject_ipv6_zone_identifier():
    result = validate_url(
        "https://[fe80::1%25eth0]/"
    )

    assert result["valid"] is False

@pytest.mark.parametrize(
    "url",
    [
        "http://127.1",
        "http://2130706433",
        "http://0x7f000001",
        "http://0177.0.0.1",
    ],
)
def test_reject_nonstandard_ipv4_representations(url):
    result = validate_url(url)

    assert result["valid"] is False


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1",
        "http://192.168.1.1",
    ],
)
def test_accept_standard_ipv4_representations(url):
    result = validate_url(url)

    assert result["valid"] is True


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com\u200b.evil/",
        "https://exam\u00adple.com/",
        "https://example.com\u202e.evil/",
    ],
)
def test_reject_unicode_format_characters(url):
    result = validate_url(url)

    assert result["valid"] is False

@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://bücher.de/",
            "https://xn--bcher-kva.de/",
        ),
        (
            "https://faß.de/",
            "https://xn--fa-hia.de/",
        ),
        (
            "https://example.com/",
            "https://example.com/",
        ),
    ],
)
def test_accept_valid_idn_and_ascii_hostnames(url, expected):
    result = validate_url(url)

    assert result["valid"] is True
    assert result["normalized_url"] == expected


@pytest.mark.parametrize(
    "url",
    [
        "https://xn--/",
        "https://xn--invalid-.com/",
        "https://a\u200d.com/",
    ],
)
def test_reject_invalid_idn_hostnames(url):
    result = validate_url(url)

    assert result["valid"] is False

@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://ｅxample.com/",
            "https://example.com/",
        ),
        (
            "https://example。com/",
            "https://example.com/",
        ),
    ],
)
def test_normalize_uts46_unicode_hostname(url, expected):
    result = validate_url(url)

    assert result["valid"] is True
    assert result["normalized_url"] == expected


def test_reject_percent_encoded_hostname():
    result = validate_url("https://%65xample.com/")

    assert result["valid"] is False
