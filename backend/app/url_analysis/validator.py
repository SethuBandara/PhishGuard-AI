
import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit, urlunsplit

import idna

from app.core.config import settings


SUPPORTED_SCHEMES = {"http", "https"}

HOST_LABEL_PATTERN = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)

INVALID_PERCENT_PATTERN = re.compile(
    r"%(?![0-9a-fA-F]{2})"
)

SCHEME_PATTERN = re.compile(
    r"^([a-zA-Z][a-zA-Z0-9+.-]*):"
)

# Detect hexadecimal IPv4 components.
HEX_IPV4_PATTERN = re.compile(
    r"^0[xX][0-9a-fA-F]+$"
)


def _validate_hostname(hostname: str) -> tuple[bool, str]:
    """Validate a hostname and return its normalized ASCII form."""

    if not hostname:
        return False, ""

    # Reject IPv6 zone identifiers.
    if "%" in hostname:
        return False, ""

    # Permit exactly one trailing DNS root dot.
    if hostname.endswith("."):
        hostname = hostname[:-1]

    if not hostname or hostname.endswith("."):
        return False, ""

    # Accept valid IPv4 and IPv6 addresses.
    try:
        ip = ipaddress.ip_address(hostname)
        return True, ip.compressed.lower()
    except ValueError:
        pass

    # Reject non-standard IPv4 representations.
    # Examples: 127.1, 2130706433, 0x7f000001.
    #
    # Browsers may interpret these as IPv4 addresses,
    # even though Python does not recognize them as
    # canonical IPv4 addresses.

    labels = hostname.split(".")
    last_label = labels[-1]

    if (
        last_label.isdigit()
        or HEX_IPV4_PATTERN.fullmatch(last_label)
    ):
        return False, ""

    # Reject malformed dotted-decimal IPv4 addresses.
    if (
        len(labels) == 4
        and all(label.isdigit() for label in labels)
    ):
        return False, ""

    # Convert internationalized domain names using
    # UTS #46 non-transitional processing.
    try:
        ascii_hostname = idna.encode(
            hostname,
            uts46=True,
            transitional=False,
            std3_rules=True,
        ).decode("ascii")

    except idna.IDNAError:
        return False, ""

    ascii_hostname = ascii_hostname.lower()

    if len(ascii_hostname) > 253:
        return False, ""

    labels = ascii_hostname.split(".")

    for label in labels:
        if not HOST_LABEL_PATTERN.fullmatch(label):
            return False, ""

    return True, ascii_hostname


def _failure(message: str) -> dict:
    """Return a consistent validation failure."""

    return {
        "valid": False,
        "message": message,
    }


def validate_url(url: str) -> dict:
    """
    Validate and normalize an HTTP/HTTPS URL.

    This function only analyzes the supplied string.
    It never makes network requests or visits websites.
    """

    if not isinstance(url, str) or not url.strip():
        return _failure("URL cannot be empty.")

    # Reject Unicode control and formatting characters.
    # This prevents invisible characters from being silently
    # removed during IDN hostname normalization.
    if any(
        unicodedata.category(char) in {"Cc", "Cf"}
        for char in url
    ):
        return _failure(
            "URL contains invalid control or formatting characters."
        )

    url = url.strip()

    if len(url) > settings.max_url_length:
        return _failure(
            "URL exceeds the maximum allowed length."
        )

    if any(char.isspace() for char in url):
        return _failure(
            "URL must not contain whitespace."
        )

    if "\\" in url:
        return _failure(
            "URL must not contain backslashes."
        )

    if INVALID_PERCENT_PATTERN.search(url):
        return _failure(
            "URL contains an invalid percent encoding."
        )

    # Identify explicit schemes.
    if "://" not in url:
        scheme_match = SCHEME_PATTERN.match(url)

        if scheme_match:
            possible_scheme = scheme_match.group(1).lower()
            remainder = url[scheme_match.end():]

            # Distinguish hostname:port from unsupported schemes.
            looks_like_host_port = (
                remainder.isdigit()
                and (
                    "." in possible_scheme
                    or possible_scheme == "localhost"
                )
            )

            if not looks_like_host_port:
                return _failure(
                    "URL contains a malformed or unsupported scheme."
                )

            url = "https://" + url
        else:
            url = "https://" + url

    try:
        parsed = urlsplit(url)

        scheme = parsed.scheme.lower()

        if scheme not in SUPPORTED_SCHEMES:
            return _failure(
                "Only HTTP and HTTPS URLs are supported."
            )

        if not parsed.netloc:
            return _failure(
                "URL must contain a hostname."
            )

        # Reject embedded usernames and passwords.
        if (
            parsed.username is not None
            or parsed.password is not None
        ):
            return _failure(
                "URLs containing usernames or passwords are not allowed."
            )

        if "@" in parsed.netloc:
            return _failure(
                "URL contains invalid authority syntax."
            )

        # Reject an explicitly empty port.
        if parsed.netloc.endswith(":"):
            return _failure(
                "URL contains an invalid or empty port."
            )

        hostname = parsed.hostname

        if not hostname:
            return _failure(
                "URL must contain a valid hostname."
            )

        valid_hostname, normalized_hostname = (
            _validate_hostname(hostname)
        )

        if not valid_hostname:
            return _failure(
                "URL contains an invalid hostname."
            )

        try:
            port = parsed.port
        except ValueError:
            return _failure(
                "URL contains an invalid port."
            )

        # Reconstruct IPv6 addresses with square brackets.
        try:
            ip_address = ipaddress.ip_address(
                normalized_hostname
            )
            is_ipv6 = ip_address.version == 6
        except ValueError:
            is_ipv6 = False

        authority_host = (
            f"[{normalized_hostname}]"
            if is_ipv6
            else normalized_hostname
        )

        # Omit default ports during normalization.
        if port is not None:
            if not 0 <= port <= 65535:
                return _failure(
                    "URL port must be between 0 and 65535."
                )

            is_default_port = (
                (scheme == "http" and port == 80)
                or (scheme == "https" and port == 443)
            )

            if not is_default_port:
                authority_host = (
                    f"{authority_host}:{port}"
                )

        normalized_url = urlunsplit((
            scheme,
            authority_host,
            parsed.path or "/",
            parsed.query,
            parsed.fragment,
        ))

        return {
            "valid": True,
            "message": "URL format is valid.",
            "normalized_url": normalized_url,
        }

    except ValueError:
        return _failure(
            "Unable to parse the URL."
        )
