"""Logging configuration for apk-perm-audit."""

from __future__ import annotations

import logging
import sys

PACKAGE_LOGGER_NAME = "apk_perm_audit"


def configure_logging(level: str = "WARNING") -> logging.Logger:
    """Configure package logging to stderr without leaking duplicate handlers."""
    logger = logging.getLogger(PACKAGE_LOGGER_NAME)
    numeric_level = getattr(logging, level.upper(), logging.WARNING)
    logger.setLevel(numeric_level)
    logger.propagate = False

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    for handler in logger.handlers:
        handler.setLevel(numeric_level)

    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger within the apk_perm_audit hierarchy."""
    return logging.getLogger(f"{PACKAGE_LOGGER_NAME}.{name}")
