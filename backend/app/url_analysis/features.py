
import ipaddress
import re
from urllib.parse import urlsplit

import tldextract


# Prevent tldextract from downloading a public suffix list at runtime.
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


def extract_url_features(url: str) -> dict:
    """
    Extract URL-based features without visiting the website.
    The input should be a URL already accepted by validate_url().
    """

    parsed = urlsplit(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    # Extract domain components.
    domain_info = extract_domain(hostname)

    # Check whether the hostname is an IP address.
    try:
        ipaddress.ip_address(hostname)
        has_ip_address = 1
    except ValueError:
        has_ip_address = 0

    # Convert the hostname to its ASCII IDNA representation.
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_hostname = hostname

    # Count subdomains.
    subdomain_count = (
        len(domain_info.subdomain.split("."))
        if domain_info.subdomain
        else 0
    )

    # Count digits and suspicious keywords.
    digit_count = sum(char.isdigit() for char in url)

    suspicious_keyword_count = sum(
        keyword in url.lower()
        for keyword in SUSPICIOUS_KEYWORDS
    )

    # Count special characters.
    special_characters = [
        "@", "-", "_", "?", "=", "&", "%", "."
    ]

    special_character_count = sum(
        url.count(char) for char in special_characters
    )

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),

        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_at_symbols": url.count("@"),
        "num_question_marks": url.count("?"),
        "num_equal_signs": url.count("="),
        "num_ampersands": url.count("&"),
        "num_percent_symbols": url.count("%"),

        "digit_count": digit_count,
        "digit_ratio": digit_count / len(url) if url else 0,

        "special_character_count": special_character_count,
        "has_ip_address": has_ip_address,
        "has_https": int(parsed.scheme.lower() == "https"),

        "subdomain_count": subdomain_count,
        "has_punycode": int("xn--" in ascii_hostname.lower()),

        "suspicious_keyword_count": suspicious_keyword_count,
    }

    return features
