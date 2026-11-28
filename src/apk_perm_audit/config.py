"""Configuration management for apk-perm-audit."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from apk_perm_audit.errors import ConfigError

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]


VALID_RISK_LEVELS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass
class AuditConfig:
    """Runtime and security bounds configuration for apk-perm-audit."""

    max_apk_bytes: int = 512 * 1024 * 1024  # 512 MiB
    max_manifest_bytes: int = 16 * 1024 * 1024  # 16 MiB uncompressed manifest cap
    max_resources_bytes: int = 32 * 1024 * 1024  # 32 MiB resources.arsc cap
    max_zip_entries: int = 50_000
    max_compression_ratio: float = 100.0
    max_xml_depth: int = 128
    max_xml_elements: int = 100_000
    max_string_pool_entries: int = 250_000
    max_axml_chunks: int = 250_000
    follow_symlinks: bool = False
    resolve_resource_labels: bool = True
    fail_on_risk: str | None = None
    custom_permissions_path: Path | None = None
    log_level: str = "WARNING"
    extra_rules: dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        """Validate numeric bounds and string enumerations."""
        positive_ints = {
            "max_apk_bytes": self.max_apk_bytes,
            "max_manifest_bytes": self.max_manifest_bytes,
            "max_resources_bytes": self.max_resources_bytes,
            "max_zip_entries": self.max_zip_entries,
            "max_xml_depth": self.max_xml_depth,
            "max_xml_elements": self.max_xml_elements,
            "max_string_pool_entries": self.max_string_pool_entries,
            "max_axml_chunks": self.max_axml_chunks,
        }
        for name, val in positive_ints.items():
            if not isinstance(val, int) or val <= 0:
                raise ConfigError(f"Configuration '{name}' must be a positive integer, got {val!r}")

        if not isinstance(self.max_compression_ratio, (int, float)) or self.max_compression_ratio < 1.0:
            raise ConfigError(
                f"Configuration 'max_compression_ratio' must be >= 1.0, got {self.max_compression_ratio!r}"
            )

        if self.fail_on_risk is not None:
            normalized = self.fail_on_risk.upper()
            if normalized not in VALID_RISK_LEVELS:
                raise ConfigError(
                    f"Invalid fail_on_risk {self.fail_on_risk!r}; expected one of {VALID_RISK_LEVELS}"
                )
            self.fail_on_risk = normalized

        valid_levels = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
        if self.log_level.upper() not in valid_levels:
            raise ConfigError(f"Invalid log_level {self.log_level!r}; expected one of {valid_levels}")
        self.log_level = self.log_level.upper()

        if self.custom_permissions_path is not None and not isinstance(self.custom_permissions_path, Path):
            self.custom_permissions_path = Path(self.custom_permissions_path)


def load_config(config_path: Path | None = None) -> AuditConfig:
    """Load configuration from a JSON or TOML file and environment overrides."""
    cfg = AuditConfig()

    if config_path is not None:
        resolved = config_path.expanduser()
        if not resolved.is_file():
            raise ConfigError(f"Configuration file does not exist: {config_path}")
        raw_bytes = resolved.read_bytes()
        suffix = resolved.suffix.lower()
        data: dict[str, Any]
        try:
            if suffix == ".json":
                data = json.loads(raw_bytes.decode("utf-8"))
            elif suffix == ".toml":
                if tomllib is None:
                    raise ConfigError("TOML configuration requires Python 3.11+ tomllib")
                data = tomllib.loads(raw_bytes.decode("utf-8"))
            else:
                raise ConfigError(f"Unsupported config format {suffix!r}; use .toml or .json")
        except ConfigError:
            raise
        except Exception as exc:
            raise ConfigError(f"Failed to parse configuration file {config_path}: {exc}") from exc

        if not isinstance(data, dict):
            raise ConfigError("Top-level configuration must be a mapping/object")

        section = data.get("apk_perm_audit", data)
        if not isinstance(section, dict):
            raise ConfigError("'apk_perm_audit' configuration section must be a mapping/object")

        _apply_mapping(cfg, section)

    _apply_env_overrides(cfg)
    cfg.validate()
    return cfg


def _apply_mapping(cfg: AuditConfig, mapping: dict[str, Any]) -> None:
    allowed = {
        "max_apk_bytes",
        "max_manifest_bytes",
        "max_resources_bytes",
        "max_zip_entries",
        "max_compression_ratio",
        "max_xml_depth",
        "max_xml_elements",
        "max_string_pool_entries",
        "max_axml_chunks",
        "follow_symlinks",
        "resolve_resource_labels",
        "fail_on_risk",
        "custom_permissions_path",
        "log_level",
    }
    for key, value in mapping.items():
        if key not in allowed:
            raise ConfigError(f"Unknown configuration option: {key!r}")
        if key == "custom_permissions_path" and value is not None:
            setattr(cfg, key, Path(str(value)))
        else:
            setattr(cfg, key, value)


def _apply_env_overrides(cfg: AuditConfig) -> None:
    env_int = {
        "APK_PERM_AUDIT_MAX_APK_BYTES": "max_apk_bytes",
        "APK_PERM_AUDIT_MAX_MANIFEST_BYTES": "max_manifest_bytes",
        "APK_PERM_AUDIT_MAX_ZIP_ENTRIES": "max_zip_entries",
    }
    for env_var, attr in env_int.items():
        val = os.environ.get(env_var)
        if val is not None:
            try:
                setattr(cfg, attr, int(val))
            except ValueError as exc:
                raise ConfigError(f"Environment variable {env_var} must be an integer, got {val!r}") from exc

    if env_log := os.environ.get("APK_PERM_AUDIT_LOG_LEVEL"):
        cfg.log_level = env_log.strip().upper()
