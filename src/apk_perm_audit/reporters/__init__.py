"""Report generators for terminal, JSON, and HTML output."""

from __future__ import annotations

from apk_perm_audit.models import AuditReport
from apk_perm_audit.reporters.html_reporter import render_batch_html, render_html
from apk_perm_audit.reporters.json_reporter import render_batch_json, render_json
from apk_perm_audit.reporters.terminal import render_batch_terminal, render_terminal


def render_report(
    report: AuditReport, fmt: str, use_color: bool = True
) -> str:
    """Render a single AuditReport in the requested format."""
    normalized = fmt.lower()
    if normalized == "terminal":
        return render_terminal(report, use_color=use_color)
    if normalized == "json":
        return render_json(report)
    if normalized == "html":
        return render_html(report)
    raise ValueError(f"Unsupported report format: {fmt}")


def render_batch_report(
    reports: list[AuditReport],
    failures: list[dict[str, str]],
    fmt: str,
    use_color: bool = True,
) -> str:
    """Render a batch of AuditReports (and any target failures) in the requested format."""
    normalized = fmt.lower()
    if normalized == "terminal":
        return render_batch_terminal(reports, failures, use_color=use_color)
    if normalized == "json":
        return render_batch_json(reports, failures)
    if normalized == "html":
        return render_batch_html(reports, failures)
    raise ValueError(f"Unsupported report format: {fmt}")


__all__ = [
    "render_report",
    "render_batch_report",
    "render_terminal",
    "render_batch_terminal",
    "render_json",
    "render_batch_json",
    "render_html",
    "render_batch_html",
]
