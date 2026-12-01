
import ipaddress
import re
from urllib.parse import urlsplit

import idna
import tldextract


# Prevent runtime downloads of the Public Suffix List.
extract_domain = tldextract.TLDExtract(suffix_list_urls=())


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "secure",
    "update",
    "password",
    "banking",
    "signin",
    "confirm",
    "wallet",
]


# Known URL-shortening services.
# Detection is hostname-based and never makes network requests.
URL_SHORTENING_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "buff.ly",
    "ow.ly",
    "shorturl.at",
    "rebrand.ly",
    "cutt.ly",
    "tiny.cc",
    "rb.gy",
    "lnkd.in",
    "youtu.be",
}


ENCODED_CHARACTER_PATTERN = re.compile(
    r"%[0-9a-fA-F]{2}"
)


FEATURE_NAMES = (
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
)


def extract_url_features(url: str) -> dict:
    """
    Extract numerical and structural URL features.

    Input should already have passed validate_url().

    IDN processing uses UTS #46 non-transitional
    normalization to remain consistent with the validator.

    Invalid direct port values are handled safely.
    This function never visits URLs or makes network requests.
    """

    if not isinstance(url, str):
        raise TypeError("URL must be a string.")

    parsed = urlsplit(url)

    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    # Extract domain components.
    domain_info = extract_domain(hostname)

    subdomain_count = (
        len(domain_info.subdomain.split("."))
        if domain_info.subdomain
        else 0
    )

    # Detect IPv4 and IPv6 addresses.
    try:
        ipaddress.ip_address(hostname)
        has_ip_address = 1
    except ValueError:
        has_ip_address = 0

    # Detect Punycode using the same IDNA policy
    # as the URL validator.
    try:
        ascii_hostname = idna.encode(
            hostname,
            uts46=True,
            transitional=False,
            std3_rules=True,
        ).decode("ascii").lower()

    except idna.IDNAError:
        ascii_hostname = hostname

    has_punycode = int(
        any(
            label.startswith("xn--")
            for label in ascii_hostname.split(".")
        )
    )

    # Analyze explicit port information safely.
    try:
        port = parsed.port
    except ValueError:
        # Invalid direct inputs must not crash feature extraction.
        # The main URL validator rejects these ports before
        # feature extraction in the normal API workflow.
        port = None

    default_port = (
        80 if parsed.scheme.lower() == "http" else 443
    )

    has_non_standard_port = int(
        port is not None and port != default_port
    )

    port_number = port if port is not None else 0

    # Count numeric characters.
    digit_count = sum(
        char.isdigit() for char in url
    )

    # Count suspicious keywords.
    lowercase_url = url.lower()

    suspicious_keyword_count = sum(
        keyword in lowercase_url
        for keyword in SUSPICIOUS_KEYWORDS
    )

    # Count special characters.
    special_characters = [
        "@", "-", "_", "?", "=", "&", "%", "."
    ]

    special_character_count = sum(
        url.count(char)
        for char in special_characters
    )

    # Count percent-encoded characters.
    encoded_matches = ENCODED_CHARACTER_PATTERN.findall(url)

    encoded_character_count = len(encoded_matches)

    # Detect known URL shorteners using hostname boundaries.
    has_url_shortener = int(
        any(
            hostname == domain
            or hostname.endswith("." + domain)
            for domain in URL_SHORTENING_DOMAINS
        )
    )

    # Count non-empty path segments.
    path_depth = sum(
        1 for segment in path.split("/") if segment
    )

    # Build the standardized feature dictionary.
    features = {
        # Basic URL dimensions.
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),

        # Character counts.
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_at_symbols": url.count("@"),
        "num_question_marks": url.count("?"),
        "num_equal_signs": url.count("="),
        "num_ampersands": url.count("&"),
        "num_percent_symbols": url.count("%"),

        # Numeric characteristics.
        "digit_count": digit_count,
        "digit_ratio": (
            digit_count / len(url) if url else 0.0
        ),

        # Structural characteristics.
        "special_character_count": special_character_count,
        "has_ip_address": has_ip_address,
        "has_https": int(parsed.scheme.lower() == "https"),
        "subdomain_count": subdomain_count,
        "has_punycode": has_punycode,

        # Suspicious URL indicators.
        "suspicious_keyword_count": suspicious_keyword_count,
        "has_url_shortener": has_url_shortener,
        "has_non_standard_port": has_non_standard_port,
        "port_number": port_number,
        "has_encoded_characters": int(
            encoded_character_count > 0
        ),
        "encoded_character_count": encoded_character_count,

        # Additional URL structure.
        "path_depth": path_depth,
        "has_query": int(bool(query)),
        "has_fragment": int(bool(fragment)),
        "hostname_has_digits": int(
            any(char.isdigit() for char in hostname)
        ),
        "hostname_has_hyphen": int("-" in hostname),
    }

    return features
