
import re
from urllib.parse import urlsplit, urlunsplit


def validate_url(url: str) -> dict:
    """
    Validate and normalize a URL without visiting the website.
    """

    if not isinstance(url, str) or not url.strip():
        return {
            "valid": False,
            "message": "URL cannot be empty."
        }

    url = url.strip()

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        return {
            "valid": False,
            "message": "URL contains invalid control characters."
        }

    if re.search(r"\s", url):
        return {
            "valid": False,
            "message": "URL must not contain whitespace."
        }

    # Add HTTPS if no scheme was supplied.
    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return {
                "valid": False,
                "message": "Only HTTP and HTTPS URLs are supported."
            }

        if not parsed.hostname:
            return {
                "valid": False,
                "message": "URL must contain a hostname."
            }

        # Validate the port if one was provided.
        try:
            _ = parsed.port
        except ValueError:
            return {
                "valid": False,
                "message": "URL contains an invalid port."
            }

        normalized = urlunsplit((
            parsed.scheme.lower(),
            parsed.netloc,
            parsed.path or "/",
            parsed.query,
            parsed.fragment
        ))

        return {
            "valid": True,
            "message": "URL format is valid.",
            "normalized_url": normalized
        }

    except ValueError:
        return {
            "valid": False,
            "message": "Unable to parse the URL."
        }
