
from app.url_analysis.validator import validate_url
from app.url_analysis.features import extract_url_features


def analyze_url(url: str) -> dict:
    """
    Validate a URL and extract its features.
    """

    validation_result = validate_url(url)

    if not validation_result["valid"]:
        return {
            "success": False,
            "message": validation_result["message"],
        }

    normalized_url = validation_result["normalized_url"]

    features = extract_url_features(normalized_url)

    return {
        "success": True,
        "message": "URL analysis completed successfully.",
        "normalized_url": normalized_url,
        "features": features,
    }
