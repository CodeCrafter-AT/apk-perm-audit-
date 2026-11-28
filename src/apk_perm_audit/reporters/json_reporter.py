"""Structured JSON report renderer."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from apk_perm_audit import __version__
from apk_perm_audit.models import AuditReport


def render_json(report: AuditReport, indent: int = 2) -> str:
    """Render a single AuditReport as deterministic JSON."""
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False)


def render_batch_json(
    reports: list[AuditReport],
    failures: list[dict[str, str]],
    indent: int = 2,
) -> str:
    """Render a batch scan result as structured JSON."""
    risk_summary: dict[str, int] = {
        "INFO": 0,
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0,
    }
    for rep in reports:
        risk_summary[rep.overall_risk.value] = risk_summary.get(rep.overall_risk.value, 0) + 1

    payload: dict[str, Any] = {
        "tool_version": __version__,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "batch_summary": {
            "total_targets": len(reports) + len(failures),
            "succeeded": len(reports),
            "failed": len(failures),
            "overall_risk_counts": risk_summary,
        },
        "reports": [rep.to_dict() for rep in reports],
        "failures": failures,
    }
    return json.dumps(payload, indent=indent, ensure_ascii=False)
