"""Human-readable terminal report renderer."""

from __future__ import annotations

import textwrap

from apk_perm_audit.models import AuditReport, RiskLevel

_ANSI_CODES = {
    "INFO": "\033[36m",      # Cyan
    "LOW": "\033[32m",       # Green
    "MEDIUM": "\033[33m",    # Yellow
    "HIGH": "\033[31m",      # Red
    "CRITICAL": "\033[1;31m",  # Bold Red
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "RESET": "\033[0m",
}


def _c(text: str, style: str, use_color: bool) -> str:
    if not use_color:
        return text
    prefix = _ANSI_CODES.get(style, "")
    return f"{prefix}{text}{_ANSI_CODES['RESET']}" if prefix else text


def render_terminal(report: AuditReport, use_color: bool = True) -> str:
    """Render a detailed, readable terminal security report for one target."""
    lines: list[str] = []
    sep = "=" * 78
    sub_sep = "-" * 78

    lines.append(_c(sep, "BOLD", use_color))
    lines.append(_c(f"APK-PERM-AUDIT REPORT (v{report.tool_version})", "BOLD", use_color))
    lines.append(_c(sep, "BOLD", use_color))

    app_display = report.app_name or "(unresolved / not specified)"
    ver_display = (
        f"{report.version_name or '?'} (code: {report.version_code or '?'})"
        if (report.version_name or report.version_code)
        else "unknown"
    )
    min_sdk = report.sdk_info.min_sdk if report.sdk_info.min_sdk is not None else "unknown"
    tgt_sdk = report.sdk_info.target_sdk if report.sdk_info.target_sdk is not None else "unknown"

    lines.append(f"Target          : {report.target_path}")
    lines.append(f"Input Type      : {report.input_type.upper()} ({report.apk_metadata.manifest_format})")
    lines.append(f"SHA-256         : {report.apk_metadata.sha256}")
    lines.append(f"Application Name: {app_display}")
    lines.append(f"Package Name    : {report.package_name or 'unknown'}")
    lines.append(f"Version         : {ver_display}")
    lines.append(f"Minimum SDK     : {min_sdk}")
    lines.append(f"Target SDK      : {tgt_sdk}")
    if report.apk_metadata.zip_entry_count is not None:
        abis = ", ".join(report.apk_metadata.native_abis) or "none"
        lines.append(
            f"APK Structure   : {report.apk_metadata.zip_entry_count} ZIP entries | "
            f"DEX: {len(report.apk_metadata.dex_files)} | ABIs: {abis}"
        )

    risk_badge = _c(f"[{report.overall_risk.value}]", report.overall_risk.value, use_color)
    lines.append(f"Overall Risk    : {risk_badge}")
    for r in report.overall_risk_justification:
        lines.append(f"                  - {r}")

    lines.append("")
    lines.append(_c("PERMISSION SUMMARY & RISK DISTRIBUTION", "BOLD", use_color))
    lines.append(sub_sep)
    lines.append(
        f"Total Declarations: {report.total_permission_declarations} | "
        f"Unique: {report.unique_permissions_count} | "
        f"Duplicates: {len(report.duplicate_permissions)} | "
        f"Custom: {len(report.custom_permissions)} | "
        f"Unknown: {len(report.unknown_permissions)}"
    )
    dist_parts = [
        f"{lvl}: {report.risk_distribution.get(lvl, 0)}"
        for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    ]
    lines.append("Risk Distribution : " + " | ".join(dist_parts))

    if report.sdk_info.compatibility_notes:
        lines.append("")
        lines.append(_c("SDK COMPATIBILITY ANALYSIS", "BOLD", use_color))
        lines.append(sub_sep)
        for note in report.sdk_info.compatibility_notes:
            lines.append(f"  * {note}")

    lines.append("")
    lines.append(_c("REQUESTED PERMISSIONS", "BOLD", use_color))
    lines.append(sub_sep)
    if not report.requested_permissions:
        lines.append("  No <uses-permission> entries declared.")
    else:
        for perm in report.requested_permissions:
            badge = _c(f"[{perm.risk_level.value:<8}]", perm.risk_level.value, use_color)
            dup_tag = f" (x{perm.occurrence_count} DUPLICATE)" if perm.is_duplicate else ""
            max_sdk_tag = f" [maxSdk={perm.max_sdk_version}]" if perm.max_sdk_version is not None else ""
            lines.append(
                f"{badge} {perm.identifier}{dup_tag}{max_sdk_tag}"
            )
            lines.append(
                f"           Name: {perm.human_name} | Group: {perm.group} | "
                f"Protection: {perm.protection_level} | Class: {perm.classification}"
            )
            lines.append(textwrap.fill(perm.technical_explanation, width=78, initial_indent="           Explanation: ", subsequent_indent="                        "))
            if perm.misuse_scenarios:
                lines.append(f"           Misuse Risk: {'; '.join(perm.misuse_scenarios)}")
            if perm.legitimate_use_cases:
                lines.append(f"           Legitimate : {'; '.join(perm.legitimate_use_cases)}")
            lines.append(textwrap.fill(perm.android_version_notes, width=78, initial_indent="           SDK Notes  : ", subsequent_indent="                        "))
            if perm.risk_reasons:
                lines.append(f"           Assessment : {' '.join(perm.risk_reasons)}")
            if perm.references:
                lines.append(f"           References : {', '.join(perm.references)}")
            lines.append("")

    if report.declared_permissions:
        lines.append(_c("DECLARED CUSTOM PERMISSIONS (<permission>)", "BOLD", use_color))
        lines.append(sub_sep)
        for dp in report.declared_permissions:
            lines.append(f"  * {dp.name} (protectionLevel={dp.protection_level or 'omitted -> normal'})")
            for note in dp.risk_notes:
                lines.append(f"      - {note}")

    if report.exported_components or report.sensitive_components:
        lines.append("")
        lines.append(_c("EXPORTED & SENSITIVE COMPONENTS", "BOLD", use_color))
        lines.append(sub_sep)
        shown: set[tuple[str, str]] = set()
        for comp in [*report.sensitive_components, *report.exported_components]:
            key = (comp.component_type, comp.name)
            if key in shown:
                continue
            shown.add(key)
            exp_label = "EXPORTED" if comp.effective_exported else "INTERNAL"
            perm_guard = comp.permission or comp.read_permission or comp.write_permission or "none"
            lines.append(
                f"  * [{comp.component_type.upper()}] {comp.name} ({exp_label}, perm={perm_guard})"
            )
            lines.append(f"      Reason: {comp.export_reason}")
            if comp.sensitive_flags:
                lines.append(f"      Flags : {', '.join(comp.sensitive_flags)}")

    lines.append("")
    lines.append(_c("POTENTIAL SECURITY CONCERNS", "BOLD", use_color))
    lines.append(sub_sep)
    if not report.security_concerns:
        lines.append("  No rule-triggered security concerns.")
    else:
        for finding in report.security_concerns:
            f_badge = _c(f"[{finding.severity.value}]", finding.severity.value, use_color)
            lines.append(f"  {f_badge} {finding.rule_id}: {finding.title}")
            lines.append(textwrap.fill(finding.description, width=78, initial_indent="      ", subsequent_indent="      "))
            if finding.evidence:
                lines.append(f"      Evidence: {', '.join(finding.evidence)}")
            lines.append(f"      Action  : {finding.recommendation}")

    lines.append("")
    lines.append(_c("RECOMMENDED INVESTIGATION STEPS", "BOLD", use_color))
    lines.append(sub_sep)
    for idx, step in enumerate(report.recommended_steps, start=1):
        lines.append(f"  {idx}. {step}")

    lines.append("")
    lines.append(_c("ANALYSIS SCOPE & LIMITATIONS", "BOLD", use_color))
    lines.append(sub_sep)
    for note in report.analysis_scope_notes:
        lines.append(f"  - {note}")

    if report.warnings:
        lines.append("")
        lines.append(_c("PARSE WARNINGS", "BOLD", use_color))
        lines.append(sub_sep)
        for w in report.warnings:
            lines.append(f"  ! {w}")

    lines.append(_c(sep, "BOLD", use_color))
    return "\n".join(lines)


def render_batch_terminal(
    reports: list[AuditReport],
    failures: list[dict[str, str]],
    use_color: bool = True,
) -> str:
    """Render a summary header followed by per-target terminal reports."""
    parts: list[str] = []
    parts.append(_c("=" * 78, "BOLD", use_color))
    parts.append(
        _c(
            f"BATCH AUDIT SUMMARY: {len(reports)} succeeded, {len(failures)} failed",
            "BOLD",
            use_color,
        )
    )
    parts.append(_c("=" * 78, "BOLD", use_color))
    for rep in reports:
        badge = _c(f"[{rep.overall_risk.value:<8}]", rep.overall_risk.value, use_color)
        parts.append(
            f"  {badge} {rep.package_name or 'unknown'} | "
            f"perms={rep.unique_permissions_count} | {rep.target_path}"
        )
    if failures:
        parts.append("")
        parts.append(_c("FAILED TARGETS", "HIGH", use_color))
        for fail in failures:
            parts.append(f"  [ERROR] {fail['target']}: {fail['error']}")
    parts.append("")
    for rep in reports:
        parts.append(render_terminal(rep, use_color=use_color))
        parts.append("")
    return "\n".join(parts)
