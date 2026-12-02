from typing import Any

from app.url_analysis.features import FEATURE_NAMES


def prepare_m4_features(features: dict[str, Any]) -> list[Any]:
    """
    Build the stable feature vector for M4 integration.

    This function does not predict, score, or make reputation claims.
    """
    return [features[name] for name in FEATURE_NAMES]
