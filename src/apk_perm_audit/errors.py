"""Explicit error types and exit codes for apk-perm-audit."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """Process exit codes returned by the CLI."""

    SUCCESS = 0
    RUNTIME_ERROR = 1
    USAGE_OR_INPUT_ERROR = 2
    SECURITY_LIMIT_OR_PARSE_ERROR = 3
    RISK_THRESHOLD_EXCEEDED = 4
    PARTIAL_BATCH_FAILURE = 5


class AuditError(Exception):
    """Base exception for all apk-perm-audit errors."""

    exit_code: ExitCode = ExitCode.RUNTIME_ERROR


class ConfigError(AuditError):
    """Raised when configuration loading or validation fails."""

    exit_code = ExitCode.USAGE_OR_INPUT_ERROR


class InputValidationError(AuditError):
    """Raised when an input path or target format is invalid."""

    exit_code = ExitCode.USAGE_OR_INPUT_ERROR


class SecurityLimitError(AuditError):
    """Raised when an untrusted input exceeds safety or resource bounds."""

    exit_code = ExitCode.SECURITY_LIMIT_OR_PARSE_ERROR


class ApkInspectionError(AuditError):
    """Raised when an APK/ZIP archive cannot be safely inspected."""

    exit_code = ExitCode.SECURITY_LIMIT_OR_PARSE_ERROR


class ManifestParseError(AuditError):
    """Raised when AndroidManifest.xml (binary AXML or plain XML) is malformed."""

    exit_code = ExitCode.SECURITY_LIMIT_OR_PARSE_ERROR
