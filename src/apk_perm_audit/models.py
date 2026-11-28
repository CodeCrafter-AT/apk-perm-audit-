"""Core domain data models for apk-perm-audit."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class RiskLevel(str, Enum):
    """Descriptive risk classification levels."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        order = {
            "INFO": 0,
            "LOW": 1,
            "MEDIUM": 2,
            "HIGH": 3,
            "CRITICAL": 4,
        }
        return order[self.value]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, RiskLevel):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, RiskLevel):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, RiskLevel):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, RiskLevel):
            return NotImplemented
        return self.rank < other.rank


@dataclass(frozen=True)
class PermissionIntel:
    """Knowledge-base entry for an Android permission."""

    identifier: str
    short_name: str
    human_name: str
    protection_level: str
    group: str
    base_risk: RiskLevel
    technical_explanation: str
    misuse_scenarios: tuple[str, ...]
    legitimate_use_cases: tuple[str, ...]
    android_version_notes: str
    references: tuple[str, ...]
    deprecated_in_api: int | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["base_risk"] = self.base_risk.value
        return data


@dataclass
class IntentFilterInfo:
    """Parsed <intent-filter> element inside a component."""

    actions: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    data_schemes: list[str] = field(default_factory=list)
    data_hosts: list[str] = field(default_factory=list)
    data_mime_types: list[str] = field(default_factory=list)


@dataclass
class ComponentInfo:
    """Parsed Android component (<activity>, <service>, <receiver>, <provider>)."""

    component_type: str
    name: str
    exported: bool | None
    effective_exported: bool
    export_reason: str
    enabled: bool = True
    permission: str | None = None
    read_permission: str | None = None
    write_permission: str | None = None
    authorities: str | None = None
    grant_uri_permissions: bool = False
    process: str | None = None
    intent_filters: list[IntentFilterInfo] = field(default_factory=list)
    sensitive_flags: list[str] = field(default_factory=list)


@dataclass
class DeclaredPermission:
    """Permission declared by the app via <permission>."""

    name: str
    protection_level: str | None = None
    permission_group: str | None = None
    label: str | None = None
    description: str | None = None
    risk_notes: list[str] = field(default_factory=list)


@dataclass
class RawUsesPermission:
    """Raw <uses-permission> or <uses-permission-sdk-23> entry from manifest."""

    name: str
    element_tag: str = "uses-permission"
    max_sdk_version: int | None = None
    uses_permission_flags: str | None = None


@dataclass
class UsesFeatureInfo:
    """Parsed <uses-feature> entry."""

    name: str
    required: bool = True


@dataclass
class SdkInfo:
    """SDK version metadata extracted from <uses-sdk> and <manifest>."""

    min_sdk: int | None = None
    target_sdk: int | None = None
    max_sdk: int | None = None
    compile_sdk: int | None = None
    compile_sdk_codename: str | None = None
    compatibility_notes: list[str] = field(default_factory=list)


@dataclass
class ApplicationFlags:
    """Security-relevant attributes on the <application> element."""

    label: str | None = None
    resolved_label: str | None = None
    debuggable: bool | None = None
    allow_backup: bool | None = None
    uses_cleartext_traffic: bool | None = None
    network_security_config: str | None = None
    request_legacy_external_storage: bool | None = None
    test_only: bool | None = None


@dataclass
class ParsedManifest:
    """Normalized representation of an AndroidManifest.xml (binary AXML or plain XML)."""

    manifest_format: str  # "binary_axml" | "plain_xml"
    package_name: str | None = None
    version_code: str | None = None
    version_name: str | None = None
    shared_user_id: str | None = None
    sdk_info: SdkInfo = field(default_factory=SdkInfo)
    application: ApplicationFlags = field(default_factory=ApplicationFlags)
    uses_permissions: list[RawUsesPermission] = field(default_factory=list)
    declared_permissions: list[DeclaredPermission] = field(default_factory=list)
    uses_features: list[UsesFeatureInfo] = field(default_factory=list)
    queries_packages: list[str] = field(default_factory=list)
    queries_actions: list[str] = field(default_factory=list)
    components: list[ComponentInfo] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)


@dataclass
class ApkMetadata:
    """Metadata collected safely from the input APK or standalone manifest."""

    input_type: str  # "apk" | "manifest"
    file_path: str
    file_size: int
    sha256: str
    manifest_format: str
    manifest_size: int
    zip_entry_count: int | None = None
    has_dex: bool | None = None
    dex_files: list[str] = field(default_factory=list)
    native_abis: list[str] = field(default_factory=list)
    v1_signature_files: list[str] = field(default_factory=list)
    has_resources_arsc: bool | None = None


@dataclass
class RequestedPermissionAudit:
    """Assessed permission entry in the final audit report."""

    identifier: str
    short_name: str
    human_name: str
    classification: str  # "standard_known" | "standard_unknown" | "custom_declared" | "custom_or_vendor"
    protection_level: str
    group: str
    risk_level: RiskLevel
    occurrence_count: int
    is_duplicate: bool
    is_custom: bool
    is_unknown: bool
    max_sdk_version: int | None
    uses_permission_flags: str | None
    element_tags: list[str]
    risk_reasons: list[str]
    technical_explanation: str
    misuse_scenarios: list[str]
    legitimate_use_cases: list[str]
    android_version_notes: str
    references: list[str]


@dataclass
class SecurityFinding:
    """Explicit rule-backed security finding."""

    rule_id: str
    title: str
    severity: RiskLevel
    category: str
    description: str
    evidence: list[str]
    recommendation: str


@dataclass
class AuditReport:
    """Complete security audit report for a single APK or AndroidManifest.xml."""

    tool_version: str
    generated_at: str
    target_path: str
    input_type: str
    app_name: str | None
    package_name: str | None
    version_code: str | None
    version_name: str | None
    sdk_info: SdkInfo
    application_flags: ApplicationFlags
    apk_metadata: ApkMetadata
    total_permission_declarations: int
    unique_permissions_count: int
    duplicate_permissions: list[str]
    unknown_permissions: list[str]
    custom_permissions: list[str]
    risk_distribution: dict[str, int]
    permission_groups: dict[str, list[str]]
    overall_risk: RiskLevel
    overall_risk_justification: list[str]
    requested_permissions: list[RequestedPermissionAudit]
    declared_permissions: list[DeclaredPermission]
    exported_components: list[ComponentInfo]
    sensitive_components: list[ComponentInfo]
    security_concerns: list[SecurityFinding]
    recommended_steps: list[str]
    analysis_scope_notes: list[str]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert report cleanly to JSON-serializable dictionary."""
        return _serialize(self)


def _serialize(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if hasattr(obj, "__dataclass_fields__"):
        return {k: _serialize(getattr(obj, k)) for k in obj.__dataclass_fields__}
    if isinstance(obj, dict):
        return {str(k): _serialize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_serialize(v) for v in obj]
    return obj
