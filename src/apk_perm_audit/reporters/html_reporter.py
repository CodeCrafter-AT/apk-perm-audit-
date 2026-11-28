"""Self-contained, XSS-safe HTML5 security report renderer."""

from __future__ import annotations

import html

from apk_perm_audit import __version__
from apk_perm_audit.models import AuditReport


def _esc(val: object) -> str:
    return html.escape("" if val is None else str(val), quote=True)


_CSS = """
:root {
  --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #e2e8f0;
  --muted: #94a3b8; --info: #38bdf8; --low: #4ade80; --medium: #facc15;
  --high: #f87171; --critical: #ef4444;
}
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; }
.container { max-width: 1120px; margin: 0 auto; }
h1, h2, h3 { margin-top: 0; color: #f8fafc; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px;
  padding: 20px; margin-bottom: 20px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
.kv { background: #0f172a; padding: 10px 14px; border-radius: 6px; border: 1px solid var(--border); }
.kv .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
.kv .value { font-size: 15px; font-weight: 600; word-break: break-word; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px;
  font-weight: 700; text-transform: uppercase; }
.badge-INFO { background: rgba(56,189,248,.18); color: var(--info); border: 1px solid var(--info); }
.badge-LOW { background: rgba(74,222,128,.18); color: var(--low); border: 1px solid var(--low); }
.badge-MEDIUM { background: rgba(250,204,21,.18); color: var(--medium); border: 1px solid var(--medium); }
.badge-HIGH { background: rgba(248,113,113,.18); color: var(--high); border: 1px solid var(--high); }
.badge-CRITICAL { background: rgba(239,68,68,.28); color: #fecaca; border: 1px solid var(--critical); }
table { width: 100%; border-collapse: collapse; margin-top: 10px; }
th, td { text-align: left; padding: 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-size: 12px; text-transform: uppercase; }
code { background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 13px; }
ul { margin: 6px 0; padding-left: 20px; }
.disclaimer { border-left: 4px solid var(--info); padding-left: 14px; color: #cbd5e1; }
a { color: #7dd3fc; }
"""


def render_html(report: AuditReport) -> str:
    """Render a self-contained HTML5 audit report for a single target."""
    body = _render_report_section(report)
    title = f"apk-perm-audit Report — {_esc(report.package_name or report.target_path)}"
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>{title}</title>\n"
        f"<style>{_CSS}</style>\n"
        "</head>\n<body>\n<div class=\"container\">\n"
        f"{body}\n"
        "</div>\n</body>\n</html>\n"
    )


def render_batch_html(
    reports: list[AuditReport],
    failures: list[dict[str, str]],
) -> str:
    """Render a self-contained HTML5 report for a batch scan."""
    summary_rows = "".join(
        "<tr>"
        f"<td><span class=\"badge badge-{_esc(r.overall_risk.value)}\">{_esc(r.overall_risk.value)}</span></td>"
        f"<td><code>{_esc(r.package_name or 'unknown')}</code></td>"
        f"<td>{_esc(r.app_name or '-')}</td>"
        f"<td>{_esc(r.unique_permissions_count)}</td>"
        f"<td><code>{_esc(r.target_path)}</code></td>"
        "</tr>"
        for r in reports
    )
    failure_rows = "".join(
        f"<li><code>{_esc(f['target'])}</code>: {_esc(f['error'])}</li>" for f in failures
    )
    failure_block = (
        f"<div class=\"card\"><h2>Failed Targets ({len(failures)})</h2><ul>{failure_rows}</ul></div>"
        if failures
        else ""
    )
    sections = "\n<hr style=\"border-color:#334155;margin:32px 0\">\n".join(
        _render_report_section(r) for r in reports
    )
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<title>apk-perm-audit Batch Report</title>\n"
        f"<style>{_CSS}</style>\n"
        "</head>\n<body>\n<div class=\"container\">\n"
        "<div class=\"card\">"
        f"<h1>apk-perm-audit Batch Summary (v{_esc(__version__)})</h1>"
        f"<p>Scanned {len(reports) + len(failures)} target(s): "
        f"{len(reports)} succeeded, {len(failures)} failed.</p>"
        "<table><thead><tr><th>Risk</th><th>Package</th><th>App Name</th>"
        "<th>Unique Perms</th><th>Target</th></tr></thead>"
        f"<tbody>{summary_rows}</tbody></table>"
        "</div>\n"
        f"{failure_block}\n"
        f"{sections}\n"
        "</div>\n</body>\n</html>\n"
    )


def _render_report_section(report: AuditReport) -> str:
    sdk_min = report.sdk_info.min_sdk if report.sdk_info.min_sdk is not None else "unknown"
    sdk_tgt = report.sdk_info.target_sdk if report.sdk_info.target_sdk is not None else "unknown"
    ver = (
        f"{report.version_name or '?'} (code {report.version_code or '?'})"
        if (report.version_name or report.version_code)
        else "unknown"
    )

    dist_badges = " ".join(
        f"<span class=\"badge badge-{lvl}\">{lvl}: {report.risk_distribution.get(lvl, 0)}</span>"
        for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )

    perm_rows = []
    for p in report.requested_permissions:
        dup = f" <span class=\"badge badge-LOW\">x{p.occurrence_count}</span>" if p.is_duplicate else ""
        refs = " ".join(
            f"<a href=\"{_esc(u)}\" target=\"_blank\" rel=\"noopener noreferrer\">docs</a>"
            for u in p.references
        )
        misuse = "".join(f"<li>{_esc(m)}</li>" for m in p.misuse_scenarios)
        legit = "".join(f"<li>{_esc(l)}</li>" for l in p.legitimate_use_cases)
        perm_rows.append(
            "<tr>"
            f"<td><span class=\"badge badge-{_esc(p.risk_level.value)}\">{_esc(p.risk_level.value)}</span></td>"
            f"<td><code>{_esc(p.identifier)}</code>{dup}<br>"
            f"<small>{_esc(p.human_name)} ({_esc(p.group)} / {_esc(p.protection_level)})</small></td>"
            f"<td>{_esc(p.technical_explanation)}"
            f"<br><small><strong>SDK notes:</strong> {_esc(p.android_version_notes)}</small>"
            f"<details><summary>Misuse &amp; Legitimate Use Cases</summary>"
            f"<strong>Potential Misuse:</strong><ul>{misuse}</ul>"
            f"<strong>Legitimate Uses:</strong><ul>{legit}</ul>"
            f"{refs}</details></td>"
            "</tr>"
        )

    perm_table = (
        "<table><thead><tr><th>Risk</th><th>Permission</th><th>Technical Details</th></tr></thead>"
        f"<tbody>{''.join(perm_rows)}</tbody></table>"
        if perm_rows
        else "<p>No requested permissions declared.</p>"
    )

    findings_html = "".join(
        "<div class=\"kv\" style=\"margin-bottom:10px\">"
        f"<span class=\"badge badge-{_esc(f.severity.value)}\">{_esc(f.severity.value)}</span> "
        f"<strong>{_esc(f.rule_id)}: {_esc(f.title)}</strong>"
        f"<p style=\"margin:6px 0\">{_esc(f.description)}</p>"
        f"<small><strong>Recommendation:</strong> {_esc(f.recommendation)}</small>"
        "</div>"
        for f in report.security_concerns
    ) or "<p>No rule-triggered security concerns.</p>"

    comp_rows = "".join(
        "<tr>"
        f"<td>{_esc(c.component_type)}</td>"
        f"<td><code>{_esc(c.name)}</code></td>"
        f"<td>{'Yes' if c.effective_exported else 'No'} ({_esc(c.export_reason)})</td>"
        f"<td><code>{_esc(c.permission or c.read_permission or c.write_permission or 'none')}</code></td>"
        f"<td>{_esc(', '.join(c.sensitive_flags) or '-')}</td>"
        "</tr>"
        for c in report.exported_components
    )
    comp_table = (
        "<table><thead><tr><th>Type</th><th>Name</th><th>Exported</th><th>Permission</th><th>Flags</th></tr></thead>"
        f"<tbody>{comp_rows}</tbody></table>"
        if comp_rows
        else "<p>No exported components detected.</p>"
    )

    steps_li = "".join(f"<li>{_esc(s)}</li>" for s in report.recommended_steps)
    scope_li = "".join(f"<li>{_esc(s)}</li>" for s in report.analysis_scope_notes)

    return (
        "<div class=\"card\">"
        f"<h1>apk-perm-audit Report <span class=\"badge badge-{_esc(report.overall_risk.value)}\">"
        f"{_esc(report.overall_risk.value)}</span></h1>"
        f"<p>Generated {_esc(report.generated_at)} by apk-perm-audit v{_esc(report.tool_version)}</p>"
        "<div class=\"grid\">"
        f"<div class=\"kv\"><div class=\"label\">Application</div><div class=\"value\">{_esc(report.app_name or 'unresolved')}</div></div>"
        f"<div class=\"kv\"><div class=\"label\">Package Name</div><div class=\"value\"><code>{_esc(report.package_name or 'unknown')}</code></div></div>"
        f"<div class=\"kv\"><div class=\"label\">Version</div><div class=\"value\">{_esc(ver)}</div></div>"
        f"<div class=\"kv\"><div class=\"label\">SDK (Min / Target)</div><div class=\"value\">{_esc(sdk_min)} / {_esc(sdk_tgt)}</div></div>"
        f"<div class=\"kv\"><div class=\"label\">Total / Unique Perms</div><div class=\"value\">{_esc(report.total_permission_declarations)} / {_esc(report.unique_permissions_count)}</div></div>"
        f"<div class=\"kv\"><div class=\"label\">Input Format</div><div class=\"value\">{_esc(report.input_type)} ({_esc(report.apk_metadata.manifest_format)})</div></div>"
        "</div>"
        f"<p style=\"margin-top:14px\"><strong>SHA-256:</strong> <code>{_esc(report.apk_metadata.sha256)}</code></p>"
        f"<p><strong>Risk Distribution:</strong> {dist_badges}</p>"
        "</div>"
        "<div class=\"card\">"
        f"<h2>Requested Permissions ({report.unique_permissions_count})</h2>"
        f"{perm_table}"
        "</div>"
        "<div class=\"card\">"
        f"<h2>Potential Security Concerns ({len(report.security_concerns)})</h2>"
        f"{findings_html}"
        "</div>"
        "<div class=\"card\">"
        f"<h2>Exported Components ({len(report.exported_components)})</h2>"
        f"{comp_table}"
        "</div>"
        "<div class=\"card\">"
        "<h2>Recommended Investigation Steps</h2>"
        f"<ul>{steps_li}</ul>"
        "<h3>Analysis Scope &amp; Limitations</h3>"
        f"<div class=\"disclaimer\"><ul>{scope_li}</ul></div>"
        "</div>"
    )
