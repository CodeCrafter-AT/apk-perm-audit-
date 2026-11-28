"""Static Android manifest analysis and rule-backed risk assessment engine."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

from apk_perm_audit import __version__
from apk_perm_audit.apk_inspector import InspectionResult
from apk_perm_audit.models import (
    AuditReport,
    ComponentInfo,
    DeclaredPermission,
    ParsedManifest,
    RawUsesPermission,
    RequestedPermissionAudit,
    RiskLevel,
    SecurityFinding,
)
from apk_perm_audit.permissions_db import PermissionDatabase

_ACCESSIBILITY_ACTION = "android.accessibilityservice.AccessibilityService"
_DEVICE_ADMIN_ACTION = "android.app.action.DEVICE_ADMIN_ENABLED"
_NOTIFICATION_LISTENER_ACTION = "android.service.notification.NotificationListenerService"
_SMS_RECEIVED_ACTIONS = {
    "android.provider.Telephony.SMS_RECEIVED",
    "android.provider.Telephony.SMS_DELIVER",
    "android.provider.Telephony.WAP_PUSH_RECEIVED",
}
_BOOT_ACTIONS = {
    "android.intent.action.BOOT_COMPLETED",
    "android.intent.action.LOCKED_BOOT_COMPLETED",
    "android.intent.action.QUICKBOOT_POWERON",
}
_PACKAGE_REPLACE_ACTIONS = {
    "android.intent.action.MY_PACKAGE_REPLACED",
    "android.intent.action.PACKAGE_ADDED",
}

_ANALYSIS_SCOPE_NOTES = [
    (
        "Requested permissions (<uses-permission>) represent capabilities the app asks the OS for; "
        "manifest inspection alone does NOT prove whether those permissions are actively invoked "
        "in code or granted by the user at runtime."
    ),
    (
        "Declared permissions (<permission>) define custom permissions the app exposes for IPC "
        "protection; they are distinct from permissions the app itself requests."
    ),
    (
        "Actual runtime permission usage requires bytecode/DEX API call analysis, dynamic "
        "instrumentation, or runtime observation (not performed by manifest-only scanning)."
    ),
]


def analyze_inspection(
    inspection: InspectionResult,
    db: PermissionDatabase | None = None,
) -> AuditReport:
    """Analyze inspected APK/manifest metadata and produce a structured AuditReport."""
    perm_db = db or PermissionDatabase()
    manifest = inspection.manifest
    meta = inspection.metadata

    declared_map: dict[str, DeclaredPermission] = {
        dp.name: dp for dp in manifest.declared_permissions
    }
    _assess_declared_permissions(manifest.declared_permissions)

    grouped_raw: dict[str, list[RawUsesPermission]] = defaultdict(list)
    for raw in manifest.uses_permissions:
        grouped_raw[raw.name].append(raw)

    requested_audits: list[RequestedPermissionAudit] = []
    duplicate_permissions: list[str] = []
    unknown_permissions: list[str] = []
    custom_permissions: list[str] = []
    perm_groups: dict[str, list[str]] = defaultdict(list)
    risk_dist: dict[str, int] = {lvl.value: 0 for lvl in RiskLevel}

    for perm_name, entries in grouped_raw.items():
        audit_entry = _assess_requested_permission(
            perm_name=perm_name,
            entries=entries,
            manifest=manifest,
            declared_map=declared_map,
            db=perm_db,
        )
        requested_audits.append(audit_entry)
        risk_dist[audit_entry.risk_level.value] += 1
        perm_groups[audit_entry.group].append(audit_entry.identifier)

        if audit_entry.is_duplicate:
            duplicate_permissions.append(audit_entry.identifier)
        if audit_entry.is_unknown:
            unknown_permissions.append(audit_entry.identifier)
        if audit_entry.is_custom:
            custom_permissions.append(audit_entry.identifier)

    requested_audits.sort(key=lambda p: (-p.risk_level.rank, p.group, p.identifier))
    for grp_list in perm_groups.values():
        grp_list.sort()

    _analyze_sdk_compatibility(manifest, requested_audits)
    exported_components, sensitive_components = _analyze_components(manifest.components)

    findings = _evaluate_security_rules(
        manifest=manifest,
        requested_audits=requested_audits,
        exported_components=exported_components,
        sensitive_components=sensitive_components,
        duplicate_permissions=duplicate_permissions,
    )

    overall_risk, overall_justification = _determine_overall_risk(
        requested_audits=requested_audits,
        findings=findings,
    )

    recommended_steps = _build_recommended_steps(
        manifest=manifest,
        requested_audits=requested_audits,
        findings=findings,
        exported_components=exported_components,
    )

    app_name = manifest.application.resolved_label or manifest.application.label

    return AuditReport(
        tool_version=__version__,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        target_path=meta.file_path,
        input_type=meta.input_type,
        app_name=app_name,
        package_name=manifest.package_name,
        version_code=manifest.version_code,
        version_name=manifest.version_name,
        sdk_info=manifest.sdk_info,
        application_flags=manifest.application,
        apk_metadata=meta,
        total_permission_declarations=len(manifest.uses_permissions),
        unique_permissions_count=len(requested_audits),
        duplicate_permissions=sorted(duplicate_permissions),
        unknown_permissions=sorted(unknown_permissions),
        custom_permissions=sorted(custom_permissions),
        risk_distribution=risk_dist,
        permission_groups=dict(sorted(perm_groups.items())),
        overall_risk=overall_risk,
        overall_risk_justification=overall_justification,
        requested_permissions=requested_audits,
        declared_permissions=manifest.declared_permissions,
        exported_components=exported_components,
        sensitive_components=sensitive_components,
        security_concerns=findings,
        recommended_steps=recommended_steps,
        analysis_scope_notes=list(_ANALYSIS_SCOPE_NOTES),
        warnings=list(manifest.parse_warnings),
    )


def _assess_declared_permissions(declared: list[DeclaredPermission]) -> None:
    for dp in declared:
        lvl = (dp.protection_level or "").strip().lower()
        if not lvl:
            dp.risk_notes.append(
                "Missing android:protectionLevel; Android defaults this to 'normal', allowing "
                "any installed app to request and receive this custom permission."
            )
        elif "normal" in lvl and "signature" not in lvl:
            dp.risk_notes.append(
                "Declared with 'normal' protectionLevel; any third-party app can acquire this "
                "permission silently at install time."
            )
        elif "dangerous" in lvl:
            dp.risk_notes.append(
                "Declared with 'dangerous' protectionLevel; third-party apps can request it via "
                "runtime prompt."
            )


def _assess_requested_permission(
    perm_name: str,
    entries: list[RawUsesPermission],
    manifest: ParsedManifest,
    declared_map: dict[str, DeclaredPermission],
    db: PermissionDatabase,
) -> RequestedPermissionAudit:
    count = len(entries)
    is_duplicate = count > 1
    element_tags = sorted({e.element_tag for e in entries})
    max_sdk_vals = [e.max_sdk_version for e in entries if e.max_sdk_version is not None]
    max_sdk = max(max_sdk_vals) if max_sdk_vals else None
    flags_vals = [e.uses_permission_flags for e in entries if e.uses_permission_flags]
    perm_flags = flags_vals[0] if flags_vals else None

    intel = db.lookup(perm_name)
    short_name = perm_name.rsplit(".", 1)[-1]
    risk_reasons: list[str] = []

    if intel is not None:
        classification = "standard_known"
        is_custom = False
        is_unknown = False
        risk = intel.base_risk
        risk_reasons.append(
            f"Base risk {intel.base_risk.value} per permission intelligence classification "
            f"({intel.protection_level}, group: {intel.group})."
        )

        # Contextual adjustments
        if max_sdk is not None and max_sdk <= 32 and intel.deprecated_in_api is not None:
            if risk > RiskLevel.LOW:
                risk = RiskLevel.LOW
                risk_reasons.append(
                    f"Scoped by android:maxSdkVersion={max_sdk}; mitigates legacy exposure on modern Android."
                )

        if (
            intel.short_name == "BLUETOOTH_SCAN"
            and perm_flags
            and "neverForLocation" in perm_flags
        ):
            risk_reasons.append(
                "Declares usesPermissionFlags='neverForLocation', confirming BLE scans are not "
                "used to infer user location."
            )

        if (
            manifest.sdk_info.target_sdk is not None
            and manifest.sdk_info.target_sdk < 23
            and "dangerous" in intel.protection_level
        ):
            if risk < RiskLevel.HIGH:
                risk = RiskLevel.HIGH
            risk_reasons.append(
                f"targetSdkVersion ({manifest.sdk_info.target_sdk}) < 23 grants this dangerous "
                "permission at install time without runtime user prompts."
            )

        if (
            intel.short_name == "BIND_ACCESSIBILITY_SERVICE"
            and any(e.element_tag in ("uses-permission", "uses-permission-sdk-23") for e in entries)
        ):
            risk_reasons.append(
                "Requested inside <uses-permission>; BIND_ACCESSIBILITY_SERVICE is intended as a "
                "service protection attribute on <service> rather than a client <uses-permission>."
            )

        return RequestedPermissionAudit(
            identifier=perm_name,
            short_name=intel.short_name,
            human_name=intel.human_name,
            classification=classification,
            protection_level=intel.protection_level,
            group=intel.group,
            risk_level=risk,
            occurrence_count=count,
            is_duplicate=is_duplicate,
            is_custom=is_custom,
            is_unknown=is_unknown,
            max_sdk_version=max_sdk,
            uses_permission_flags=perm_flags,
            element_tags=element_tags,
            risk_reasons=risk_reasons,
            technical_explanation=intel.technical_explanation,
            misuse_scenarios=list(intel.misuse_scenarios),
            legitimate_use_cases=list(intel.legitimate_use_cases),
            android_version_notes=intel.android_version_notes,
            references=list(intel.references),
        )

    # Not in known built-in database
    is_android_prefix = perm_name.startswith("android.permission.")
    if perm_name in declared_map:
        dp = declared_map[perm_name]
        classification = "custom_declared"
        is_custom = True
        is_unknown = False
        prot = dp.protection_level or "normal (default)"
        risk = RiskLevel.LOW if "signature" in prot else RiskLevel.MEDIUM
        risk_reasons.append(
            f"Custom permission declared by this manifest with protectionLevel='{prot}'."
        )
        explanation = (
            f"Custom application permission declared within the same manifest "
            f"(protectionLevel: {prot})."
        )
        legit = ["Internal IPC protection or app-suite component authorization."]
        misuse = ["If protectionLevel is 'normal' or omitted, third-party apps can acquire it."]
    elif not is_android_prefix:
        classification = "custom_or_vendor"
        is_custom = True
        is_unknown = True
        prot = "unknown (custom/vendor)"
        risk = RiskLevel.LOW
        risk_reasons.append(
            "Non-AOSP permission identifier (vendor, OEM, Google Play Services, or third-party app)."
        )
        explanation = (
            f"Third-party, vendor, or OEM-specific permission ({perm_name}) not in the standard "
            "AOSP permission database."
        )
        legit = ["Integration with Play Services, OEM SDKs, or companion applications."]
        misuse = ["Potentially undocumented IPC capability depending on the defining provider."]
    else:
        classification = "standard_unknown"
        is_custom = False
        is_unknown = True
        prot = "unknown (AOSP/system)"
        risk = RiskLevel.MEDIUM
        risk_reasons.append(
            "Uses android.permission.* namespace but is absent from the built-in intelligence "
            "database (may be an OEM/hidden system permission or newer API permission)."
        )
        explanation = (
            f"Unrecognized permission under the android.permission.* namespace ({perm_name}). "
            "Verify against the target Android API level documentation."
        )
        legit = ["Recently introduced Android API permission or system/OEM-only capability."]
        misuse = ["Hidden or privileged API access if running on modified firmware."]

    if is_duplicate:
        risk_reasons.append(f"Declared {count} times in the manifest (duplicate declaration).")

    return RequestedPermissionAudit(
        identifier=perm_name,
        short_name=short_name,
        human_name=short_name.replace("_", " ").title(),
        classification=classification,
        protection_level=prot,
        group="Custom / Vendor" if is_custom else "Unclassified AOSP",
        risk_level=risk,
        occurrence_count=count,
        is_duplicate=is_duplicate,
        is_custom=is_custom,
        is_unknown=is_unknown,
        max_sdk_version=max_sdk,
        uses_permission_flags=perm_flags,
        element_tags=element_tags,
        risk_reasons=risk_reasons,
        technical_explanation=explanation,
        misuse_scenarios=misuse,
        legitimate_use_cases=legit,
        android_version_notes="Verify exact API behavior against official Android SDK documentation.",
        references=["https://developer.android.com/reference/android/Manifest.permission"],
    )


def _analyze_sdk_compatibility(
    manifest: ParsedManifest, requested: list[RequestedPermissionAudit]
) -> None:
    sdk = manifest.sdk_info
    notes = sdk.compatibility_notes
    notes.clear()

    if sdk.min_sdk is None and sdk.target_sdk is None:
        notes.append(
            "No <uses-sdk> element or SDK attributes found; target SDK defaults to legacy compatibility behavior."
        )
        return

    if sdk.min_sdk is not None and sdk.min_sdk < 23:
        notes.append(
            f"minSdkVersion={sdk.min_sdk} supports devices prior to Android 6.0 (API 23) where "
            "runtime permission revocation did not exist."
        )

    if sdk.target_sdk is None:
        notes.append("targetSdkVersion is omitted; modern runtime and scoped storage protections may not apply.")
    else:
        t = sdk.target_sdk
        if t < 23:
            notes.append(
                f"targetSdkVersion={t} (< 23): dangerous permissions are granted automatically at "
                "install time without runtime user approval prompts."
            )
        if t < 29:
            notes.append(
                f"targetSdkVersion={t} (< 29): Scoped Storage is not enforced by default."
            )
        if t < 30:
            notes.append(
                f"targetSdkVersion={t} (< 30): Android 11 package-visibility filtering (<queries>) "
                "and background-location separation rules are weakened."
            )
        if t < 31:
            notes.append(
                f"targetSdkVersion={t} (< 31): components with <intent-filter> without explicit "
                "android:exported default to exported=true."
            )
        if t < 33:
            notes.append(
                f"targetSdkVersion={t} (< 33): POST_NOTIFICATIONS runtime prompt is not enforced by the OS."
            )

    if sdk.target_sdk is not None and sdk.target_sdk >= 33:
        legacy_storage = [
            p.short_name
            for p in requested
            if p.short_name in ("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE")
            and (p.max_sdk_version is None or p.max_sdk_version >= 33)
        ]
        if legacy_storage:
            notes.append(
                f"Declares {', '.join(legacy_storage)} without maxSdkVersion<=32 while targeting API {sdk.target_sdk}; "
                "review migration to READ_MEDIA_* / Photo Picker."
            )


def _analyze_components(
    components: list[ComponentInfo],
) -> tuple[list[ComponentInfo], list[ComponentInfo]]:
    exported: list[ComponentInfo] = []
    sensitive: list[ComponentInfo] = []

    for comp in components:
        flags: list[str] = []
        all_actions = {act for ifl in comp.intent_filters for act in ifl.actions}
        all_schemes = {sch for ifl in comp.intent_filters for sch in ifl.data_schemes}
        all_cats = {cat for ifl in comp.intent_filters for cat in ifl.categories}

        if comp.effective_exported:
            exported.append(comp)
            if comp.component_type in ("service", "receiver") and not comp.permission:
                if comp.permission != _ACCESSIBILITY_ACTION:
                    flags.append("unprotected_exported_background_component")
            if comp.component_type == "provider":
                if not comp.permission and not comp.read_permission and not comp.write_permission:
                    flags.append("unprotected_exported_provider")
                if comp.grant_uri_permissions:
                    flags.append("grant_uri_permissions_enabled")
            if comp.exported is None and comp.intent_filters:
                flags.append("implicitly_exported_via_intent_filter")

        if _ACCESSIBILITY_ACTION in all_actions or comp.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE":
            flags.append("accessibility_service")
        if _DEVICE_ADMIN_ACTION in all_actions or comp.permission == "android.permission.BIND_DEVICE_ADMIN":
            flags.append("device_admin_receiver")
        if _NOTIFICATION_LISTENER_ACTION in all_actions or comp.permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE":
            flags.append("notification_listener_service")
        if all_actions & _SMS_RECEIVED_ACTIONS:
            flags.append("sms_broadcast_receiver")
        if all_actions & _BOOT_ACTIONS:
            flags.append("boot_completed_receiver")
        if all_actions & _PACKAGE_REPLACE_ACTIONS:
            flags.append("package_lifecycle_receiver")
        if "android.intent.category.BROWSABLE" in all_cats and all_schemes:
            flags.append(f"browsable_deeplink({','.join(sorted(all_schemes))})")

        comp.sensitive_flags = flags
        if flags:
            sensitive.append(comp)

    return exported, sensitive


def _evaluate_security_rules(
    manifest: ParsedManifest,
    requested_audits: list[RequestedPermissionAudit],
    exported_components: list[ComponentInfo],
    sensitive_components: list[ComponentInfo],
    duplicate_permissions: list[str],
) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    perm_set = {p.identifier for p in requested_audits}
    short_set = {p.short_name for p in requested_audits}
    target_sdk = manifest.sdk_info.target_sdk

    has_internet = "INTERNET" in short_set
    has_sms = bool(short_set & {"READ_SMS", "RECEIVE_SMS", "SEND_SMS"})
    has_accessibility = (
        "BIND_ACCESSIBILITY_SERVICE" in short_set
        or any("accessibility_service" in c.sensitive_flags for c in sensitive_components)
    )
    has_device_admin = (
        "BIND_DEVICE_ADMIN" in short_set
        or any("device_admin_receiver" in c.sensitive_flags for c in sensitive_components)
    )
    has_overlay = "SYSTEM_ALERT_WINDOW" in short_set
    has_install = "REQUEST_INSTALL_PACKAGES" in short_set

    # RULE-SDK-001: Pre-API 23 targetSdk with dangerous permissions
    dangerous_perms = [p.identifier for p in requested_audits if "dangerous" in p.protection_level]
    if target_sdk is not None and target_sdk < 23 and dangerous_perms:
        findings.append(
            SecurityFinding(
                rule_id="RULE-SDK-001",
                title="Target SDK Below Android 6.0 (API 23) Bypasses Runtime Permissions",
                severity=RiskLevel.CRITICAL if len(dangerous_perms) >= 2 else RiskLevel.HIGH,
                category="SDK Compatibility",
                description=(
                    f"targetSdkVersion is {target_sdk} (< 23) while requesting {len(dangerous_perms)} "
                    "dangerous permission(s). Android grants all dangerous permissions automatically "
                    "at install time without per-permission runtime prompts."
                ),
                evidence=[f"targetSdkVersion={target_sdk}", *dangerous_perms[:10]],
                recommendation=(
                    "Raise targetSdkVersion to a modern API level (34+) and implement runtime "
                    "permission checks before invoking protected APIs."
                ),
            )
        )

    # RULE-COMBO-001: Accessibility + Overlay or Package Install
    if has_accessibility and (has_overlay or has_install):
        findings.append(
            SecurityFinding(
                rule_id="RULE-COMBO-001",
                title="High-Risk Capability Combination: Accessibility Service with Overlay/Install",
                severity=RiskLevel.CRITICAL,
                category="Permission Combination",
                description=(
                    "The manifest declares Accessibility Service capability alongside "
                    "SYSTEM_ALERT_WINDOW and/or REQUEST_INSTALL_PACKAGES. While valid for select "
                    "assistive or MDM tools, this combination enables UI automation, screen "
                    "content reading, overlay spoofing, and secondary package installation prompts."
                ),
                evidence=[
                    x
                    for x in ("AccessibilityService", "SYSTEM_ALERT_WINDOW" if has_overlay else "", "REQUEST_INSTALL_PACKAGES" if has_install else "")
                    if x
                ],
                recommendation=(
                    "Verify in DEX/source code whether the AccessibilityService strictly limits "
                    "its window event types and package scope, and confirm business justification."
                ),
            )
        )
    elif has_accessibility:
        findings.append(
            SecurityFinding(
                rule_id="RULE-PERM-001",
                title="Accessibility Service Capability Declared",
                severity=RiskLevel.HIGH,
                category="Privileged Capability",
                description=(
                    "The application includes Accessibility Service configuration/permission, "
                    "which grants cross-app UI inspection and gesture automation once enabled by the user."
                ),
                evidence=[
                    c.name for c in sensitive_components if "accessibility_service" in c.sensitive_flags
                ]
                or ["android.permission.BIND_ACCESSIBILITY_SERVICE"],
                recommendation=(
                    "Audit the AccessibilityService implementation and accessibility-service XML "
                    "config (canRetrieveWindowContent, canPerformGestures) for least privilege."
                ),
            )
        )

    # RULE-COMBO-002: SMS + Internet + Boot/Overlay
    if has_sms and has_internet and (
        any("boot_completed_receiver" in c.sensitive_flags for c in sensitive_components)
        or has_overlay
        or "RECEIVE_BOOT_COMPLETED" in short_set
    ):
        findings.append(
            SecurityFinding(
                rule_id="RULE-COMBO-002",
                title="SMS Access Combined with Network and Persistence/Overlay",
                severity=RiskLevel.HIGH,
                category="Permission Combination",
                description=(
                    "The manifest requests SMS permissions together with INTERNET and startup "
                    "persistence or screen overlay. Review carefully to ensure SMS access is "
                    "legitimate (e.g., default messenger) and not used for OTP interception."
                ),
                evidence=sorted(short_set & {"READ_SMS", "RECEIVE_SMS", "SEND_SMS", "INTERNET", "RECEIVE_BOOT_COMPLETED", "SYSTEM_ALERT_WINDOW"}),
                recommendation=(
                    "Confirm if SMS permissions can be replaced by the SMS Retriever / SMS User "
                    "Consent API, and audit network endpoints receiving SMS-derived data."
                ),
            )
        )

    # RULE-COMBO-003: Overlay + Package Install
    if has_overlay and has_install and not has_accessibility:
        findings.append(
            SecurityFinding(
                rule_id="RULE-COMBO-003",
                title="Screen Overlay Combined with Unknown-App Installation Capability",
                severity=RiskLevel.HIGH,
                category="Permission Combination",
                description=(
                    "SYSTEM_ALERT_WINDOW paired with REQUEST_INSTALL_PACKAGES can allow "
                    "application-installer UIs to be obscured or secondary APKs to be staged."
                ),
                evidence=["SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"],
                recommendation=(
                    "Verify the legitimate purpose of both special permissions and ensure overlay "
                    "windows never obscure system installer prompts."
                ),
            )
        )

    # RULE-APP-001: Debuggable flag
    if manifest.application.debuggable is True:
        findings.append(
            SecurityFinding(
                rule_id="RULE-APP-001",
                title="Application Marked android:debuggable=\"true\"",
                severity=RiskLevel.CRITICAL if dangerous_perms else RiskLevel.HIGH,
                category="Application Hardening",
                description=(
                    "android:debuggable=\"true\" allows anyone with ADB access to attach a debugger, "
                    "inspect memory, run commands via run-as, and extract app sandbox data."
                ),
                evidence=["<application android:debuggable=\"true\">"],
                recommendation=(
                    "Ensure release builds disable debugging (android:debuggable=\"false\" or omitted)."
                ),
            )
        )

    # RULE-APP-002: allowBackup
    if manifest.application.allow_backup is True:
        findings.append(
            SecurityFinding(
                rule_id="RULE-APP-002",
                title="Application Allows ADB/Cloud Backup (android:allowBackup=\"true\")",
                severity=RiskLevel.LOW,
                category="Application Hardening",
                description=(
                    "android:allowBackup=\"true\" enables extraction or injection of app private "
                    "data via backups unless restricted by fullBackupContent / dataExtractionRules."
                ),
                evidence=["<application android:allowBackup=\"true\">"],
                recommendation=(
                    "Set android:allowBackup=\"false\" for sensitive apps or define strict "
                    "dataExtractionRules / fullBackupContent exclusions."
                ),
            )
        )

    # RULE-APP-003: Cleartext traffic
    if manifest.application.uses_cleartext_traffic is True and has_internet:
        findings.append(
            SecurityFinding(
                rule_id="RULE-APP-003",
                title="Cleartext Network Traffic Explicitly Permitted",
                severity=RiskLevel.MEDIUM,
                category="Network Security",
                description=(
                    "android:usesCleartextTraffic=\"true\" permits unencrypted HTTP connections, "
                    "exposing traffic to interception or tampering on untrusted networks."
                ),
                evidence=["<application android:usesCleartextTraffic=\"true\">"],
                recommendation=(
                    "Disable global cleartext traffic and enforce HTTPS via Network Security Config."
                ),
            )
        )

    # RULE-COMP-001: Unprotected exported services/receivers/providers
    unprotected_bg = [
        c
        for c in exported_components
        if "unprotected_exported_background_component" in c.sensitive_flags
    ]
    if unprotected_bg:
        findings.append(
            SecurityFinding(
                rule_id="RULE-COMP-001",
                title="Exported Services or Broadcast Receivers Without Permission Guard",
                severity=RiskLevel.MEDIUM,
                category="Component Exposure",
                description=(
                    f"Found {len(unprotected_bg)} exported service/receiver component(s) lacking "
                    "an android:permission attribute. Any installed app can send intents to these components."
                ),
                evidence=[f"{c.component_type}: {c.name} ({c.export_reason})" for c in unprotected_bg[:10]],
                recommendation=(
                    "Set android:exported=\"false\" for internal components or protect them with "
                    "a signature-level android:permission."
                ),
            )
        )

    unprotected_prov = [
        c
        for c in exported_components
        if "unprotected_exported_provider" in c.sensitive_flags
    ]
    if unprotected_prov:
        findings.append(
            SecurityFinding(
                rule_id="RULE-COMP-002",
                title="Exported ContentProvider(s) Without Read/Write Permission Guard",
                severity=RiskLevel.HIGH,
                category="Component Exposure",
                description=(
                    f"Found {len(unprotected_prov)} exported ContentProvider(s) without an overall "
                    "permission, readPermission, or writePermission."
                ),
                evidence=[
                    f"provider: {c.name} (authorities={c.authorities or 'unset'})"
                    for c in unprotected_prov[:10]
                ],
                recommendation=(
                    "Restrict exported providers with explicit permissions or path-permissions, "
                    "or set android:exported=\"false\"."
                ),
            )
        )

    # RULE-PERM-DUP: Duplicate permission declarations
    if duplicate_permissions:
        findings.append(
            SecurityFinding(
                rule_id="RULE-PERM-DUP",
                title="Duplicate Permission Declarations Detected",
                severity=RiskLevel.LOW,
                category="Manifest Hygiene",
                description=(
                    f"Detected {len(duplicate_permissions)} permission(s) declared multiple times in "
                    "the manifest, often caused by unmerged library manifests."
                ),
                evidence=duplicate_permissions,
                recommendation=(
                    "Deduplicate <uses-permission> entries and review Gradle manifest merger output."
                ),
            )
        )

    # RULE-PERM-DECL: Weakly protected custom permissions
    weak_declared = [
        dp
        for dp in manifest.declared_permissions
        if not dp.protection_level or ("normal" in dp.protection_level.lower() and "signature" not in dp.protection_level.lower())
    ]
    if weak_declared:
        findings.append(
            SecurityFinding(
                rule_id="RULE-PERM-DECL",
                title="Custom Declared Permission(s) Using 'normal' Protection Level",
                severity=RiskLevel.MEDIUM,
                category="IPC Protection",
                description=(
                    f"{len(weak_declared)} custom <permission> declaration(s) omit protectionLevel "
                    "or use 'normal', allowing any third-party app to obtain the permission."
                ),
                evidence=[f"{dp.name} (protectionLevel={dp.protection_level or 'omitted -> normal'})" for dp in weak_declared],
                recommendation=(
                    "Use android:protectionLevel=\"signature\" for internal or same-developer IPC permissions."
                ),
            )
        )

    # RULE-DEV-ADMIN: Device admin receiver
    if has_device_admin:
        findings.append(
            SecurityFinding(
                rule_id="RULE-PERM-ADMIN",
                title="Device Administrator Capability Declared",
                severity=RiskLevel.HIGH,
                category="Privileged Capability",
                description=(
                    "Manifest declares Device Administrator capability (BIND_DEVICE_ADMIN / "
                    "DEVICE_ADMIN_ENABLED), which grants administrative policy control once activated."
                ),
                evidence=[c.name for c in sensitive_components if "device_admin_receiver" in c.sensitive_flags]
                or ["android.permission.BIND_DEVICE_ADMIN"],
                recommendation=(
                    "Verify enterprise MDM justification and review declared <device-admin> policies."
                ),
            )
        )

    # RULE-INFO-NONE: No requested permissions
    if not requested_audits and not findings:
        findings.append(
            SecurityFinding(
                rule_id="RULE-INFO-001",
                title="No Requested Permissions Declared",
                severity=RiskLevel.INFO,
                category="Manifest Hygiene",
                description="The manifest declares zero <uses-permission> entries.",
                evidence=[],
                recommendation="No permission-reduction action needed; verify component exposure if applicable.",
            )
        )

    # Keep perm_set referenced so static checks remain clean
    _ = perm_set
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id))
    return findings


def _determine_overall_risk(
    requested_audits: list[RequestedPermissionAudit],
    findings: list[SecurityFinding],
) -> tuple[RiskLevel, list[str]]:
    reasons: list[str] = []
    max_perm_risk = max((p.risk_level for p in requested_audits), default=RiskLevel.INFO)
    max_finding_risk = max((f.severity for f in findings), default=RiskLevel.INFO)

    overall = max_perm_risk if max_perm_risk >= max_finding_risk else max_finding_risk

    if max_finding_risk == RiskLevel.CRITICAL:
        crit_rules = [f.rule_id for f in findings if f.severity == RiskLevel.CRITICAL]
        reasons.append(
            f"Overall risk set to CRITICAL due to explicit rule match(es): {', '.join(crit_rules)}."
        )
    elif overall == RiskLevel.HIGH:
        high_perms = [p.short_name for p in requested_audits if p.risk_level == RiskLevel.HIGH]
        high_rules = [f.rule_id for f in findings if f.severity == RiskLevel.HIGH]
        if high_rules:
            reasons.append(f"High-severity security rule(s) triggered: {', '.join(high_rules)}.")
        if high_perms:
            reasons.append(f"Requests high-impact permission(s): {', '.join(high_perms[:6])}.")
    elif overall == RiskLevel.MEDIUM:
        med_perms = [p.short_name for p in requested_audits if p.risk_level == RiskLevel.MEDIUM]
        reasons.append(
            f"Requests standard dangerous or moderate-impact capabilities ({', '.join(med_perms[:6]) or 'component/manifest findings'}) without critical risk amplifiers."
        )
    elif overall == RiskLevel.LOW:
        reasons.append("Only low-impact permissions or minor hardening findings detected.")
    else:
        reasons.append("Only informational permissions or no high-risk indicators found.")

    return overall, reasons


def _build_recommended_steps(
    manifest: ParsedManifest,
    requested_audits: list[RequestedPermissionAudit],
    findings: list[SecurityFinding],
    exported_components: list[ComponentInfo],
) -> list[str]:
    steps: list[str] = []
    high_or_crit = [p for p in requested_audits if p.risk_level >= RiskLevel.HIGH]
    if high_or_crit:
        names = ", ".join(p.short_name for p in high_or_crit[:6])
        steps.append(
            f"Inspect DEX/Java/Kotlin call sites for high-impact permissions ({names}) to confirm "
            "whether and how they are actually invoked at runtime."
        )
    if any(p.is_custom or p.is_unknown for p in requested_audits):
        steps.append(
            "Verify custom and unrecognized permission identifiers against vendor SDKs and "
            "companion application manifests."
        )
    if exported_components:
        steps.append(
            f"Review the {len(exported_components)} exported component(s) for input validation, "
            "intent spoofing, and missing permission guards."
        )
    if manifest.sdk_info.target_sdk is not None and manifest.sdk_info.target_sdk < 33:
        steps.append(
            f"Evaluate upgrading targetSdkVersion from {manifest.sdk_info.target_sdk} to a "
            "supported modern API level to benefit from OS privacy and permission hardening."
        )
    for f in findings[:3]:
        if f.recommendation not in steps:
            steps.append(f.recommendation)

    if not steps:
        steps.append(
            "Review third-party SDK dependencies inside the APK to verify they do not introduce "
            "unexpected runtime behavior."
        )
    return steps
