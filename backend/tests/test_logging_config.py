
import logging

from app.core.logging_config import configure_logging


def test_configure_logging_sets_root_level():
    configure_logging()

    root_logger = logging.getLogger()

    assert root_logger.level == logging.INFO


def test_configure_logging_creates_console_handler():
    configure_logging()

    root_logger = logging.getLogger()

    assert any(
        isinstance(handler, logging.StreamHandler)
        for handler in root_logger.handlers
    )


def test_configure_logging_uses_standard_formatter():
    configure_logging()

    root_logger = logging.getLogger()

    console_handler = next(
        handler
        for handler in root_logger.handlers
        if isinstance(handler, logging.StreamHandler)
    )

    assert "%(asctime)s" in console_handler.formatter._fmt
    assert "%(levelname)s" in console_handler.formatter._fmt
    assert "%(name)s" in console_handler.formatter._fmt
