MESSAGES = {
    "en": {
        "scan_success": "URL analysis completed successfully.",
    },
    "si": {
        "scan_success": "URL විශ්ලේෂණය සාර්ථකව සම්පූර්ණ කරන ලදී.",
    },
    "ta": {
        "scan_success": "URL பகுப்பாய்வு வெற்றிகரமாக முடிந்தது.",
    },
}


def get_message(language: str, message_key: str) -> str:
    """
    Return a localized message.

    Falls back to English if the language or message key
    is not available.
    """

    language_messages = MESSAGES.get(language, MESSAGES["en"])

    return language_messages.get(
        message_key,
        MESSAGES["en"].get(message_key, message_key),
    )