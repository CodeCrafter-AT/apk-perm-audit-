"""Command-line interface for apk-perm-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from apk_perm_audit import __version__
from apk_perm_audit.analyzer import analyze_inspection
from apk_perm_audit.apk_inspector import discover_scan_targets, inspect_target
from apk_perm_audit.config import AuditConfig, VALID_RISK_LEVELS, load_config
from apk_perm_audit.errors import AuditError, ExitCode
from apk_perm_audit.logging_setup import configure_logging, get_logger
from apk_perm_audit.models import AuditReport, PermissionIntel, RiskLevel
from apk_perm_audit.permissions_db import PermissionDatabase
from apk_perm_audit.reporters import render_batch_report, render_report

logger = get_logger("cli")


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser with subcommands and examples."""
    parser = argparse.ArgumentParser(
        prog="apk-perm-audit",
        description=(
            "Defensive Android APK and AndroidManifest.xml permission auditing and risk "
            "assessment tool."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  apk-perm-audit scan application.apk\n"
            "  apk-perm-audit scan AndroidManifest.xml --format json\n"
            "  apk-perm-audit scan application.apk --format html --output report.html\n"
            "  apk-perm-audit scan ./apks --recursive --fail-on HIGH\n"
            "  apk-perm-audit permissions --list\n"
            "  apk-perm-audit permissions --info READ_SMS\n"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    # --- scan subcommand ---
    scan_p = subparsers.add_parser(
        "scan",
        help="Scan an APK file, standalone AndroidManifest.xml, or directory of APKs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan_p.add_argument(
        "target",
        type=Path,
        help="Path to an .apk file, AndroidManifest.xml file, or directory.",
    )
    scan_p.add_argument(
        "-f",
        "--format",
        choices=("terminal", "json", "html"),
        default="terminal",
        help="Output report format (default: terminal).",
    )
    scan_p.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write report output to a file instead of stdout.",
    )
    scan_p.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Recursively scan directories for .apk and AndroidManifest.xml targets.",
    )
    scan_p.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to TOML or JSON configuration file.",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=VALID_RISK_LEVELS,
        default=None,
        help="Exit with code 4 if any target meets or exceeds this overall risk level.",
    )
    scan_p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )
    scan_p.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Allow following symlinks during target discovery and inspection.",
    )
    scan_p.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging to stderr.",
    )
    scan_p.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress progress messages on stderr.",
    )

    # --- permissions subcommand ---
    perm_p = subparsers.add_parser(
        "permissions",
        help="Inspect the built-in Android permission intelligence database.",
    )
    perm_p.add_argument(
        "--list",
        action="store_true",
        help="List all permissions in the intelligence database.",
    )
    perm_p.add_argument(
        "--info",
        type=str,
        default=None,
        metavar="PERMISSION",
        help="Show detailed intelligence for a specific permission (short or full ID).",
    )
    perm_p.add_argument(
        "--group",
        type=str,
        default=None,
        help="Filter --list output by permission group (e.g., SMS, Location, Storage).",
    )
    perm_p.add_argument(
        "--risk",
        choices=VALID_RISK_LEVELS,
        default=None,
        help="Filter --list output by base risk level.",
    )
    perm_p.add_argument(
        "-f",
        "--format",
        choices=("terminal", "json"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    perm_p.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to TOML or JSON configuration file (supports custom_permissions_path).",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning an explicit ExitCode integer."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return int(ExitCode.USAGE_OR_INPUT_ERROR)

    try:
        if args.command == "scan":
            return _handle_scan(args)
        if args.command == "permissions":
            return _handle_permissions(args)
        parser.print_help()
        return int(ExitCode.USAGE_OR_INPUT_ERROR)
    except AuditError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return int(exc.exit_code)
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return int(ExitCode.RUNTIME_ERROR)
    except Exception as exc:  # pragma: no cover - defensive boundary
        logger.exception("Unexpected error during execution")
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return int(ExitCode.RUNTIME_ERROR)


def _handle_scan(args: argparse.Namespace) -> int:
    cfg: AuditConfig = load_config(args.config)
    if args.verbose:
        cfg.log_level = "DEBUG"
    elif args.quiet:
        cfg.log_level = "ERROR"
    if args.follow_symlinks:
        cfg.follow_symlinks = True
    if args.fail_on:
        cfg.fail_on_risk = args.fail_on
    cfg.validate()

    configure_logging(cfg.log_level)

    db = PermissionDatabase()
    if cfg.custom_permissions_path is not None:
        db.load_custom_file(cfg.custom_permissions_path)

    target_path: Path = args.target
    is_batch_input = target_path.is_dir()
    targets = discover_scan_targets(target_path, recursive=args.recursive, config=cfg)

    use_color = (
        not args.no_color
        and args.output is None
        and hasattr(sys.stdout, "isatty")
        and sys.stdout.isatty()
    )

    if not is_batch_input and len(targets) == 1:
        if not args.quiet:
            print(f"Scanning {targets[0]}...", file=sys.stderr)
        inspection = inspect_target(targets[0], cfg)
        report = analyze_inspection(inspection, db)
        rendered = render_report(report, args.format, use_color=use_color)
        _write_output(rendered, args.output)
        return _evaluate_threshold_exit([report], cfg.fail_on_risk)

    # Batch scan (directory mode)
    reports: list[AuditReport] = []
    failures: list[dict[str, str]] = []
    total = len(targets)

    for idx, item in enumerate(targets, start=1):
        if not args.quiet:
            print(f"[{idx}/{total}] Scanning {item}...", file=sys.stderr)
        try:
            inspection = inspect_target(item, cfg)
            reports.append(analyze_inspection(inspection, db))
        except AuditError as exc:
            logger.warning("Failed scanning %s: %s", item, exc)
            failures.append({"target": str(item), "error": str(exc)})

    rendered = render_batch_report(reports, failures, args.format, use_color=use_color)
    _write_output(rendered, args.output)

    if failures and not reports:
        return int(ExitCode.SECURITY_LIMIT_OR_PARSE_ERROR)
    if failures:
        return int(ExitCode.PARTIAL_BATCH_FAILURE)
    return _evaluate_threshold_exit(reports, cfg.fail_on_risk)


def _evaluate_threshold_exit(reports: list[AuditReport], fail_on_risk: str | None) -> int:
    if not fail_on_risk:
        return int(ExitCode.SUCCESS)
    threshold = RiskLevel[fail_on_risk]
    if any(r.overall_risk >= threshold for r in reports):
        return int(ExitCode.RISK_THRESHOLD_EXCEEDED)
    return int(ExitCode.SUCCESS)


def _write_output(content: str, output_path: Path | None) -> None:
    if output_path is None:
        print(content)
        return
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")


def _handle_permissions(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    db = PermissionDatabase()
    if cfg.custom_permissions_path is not None:
        db.load_custom_file(cfg.custom_permissions_path)

    if args.info:
        entry = db.lookup(args.info)
        if entry is None:
            print(f"Permission not found in intelligence database: {args.info}", file=sys.stderr)
            return int(ExitCode.USAGE_OR_INPUT_ERROR)
        if args.format == "json":
            print(json.dumps(entry.to_dict(), indent=2))
        else:
            print(_format_permission_detail(entry))
        return int(ExitCode.SUCCESS)

    if args.list or args.group or args.risk:
        risk_filter = RiskLevel[args.risk] if args.risk else None
        entries = db.list_all(group=args.group, risk=risk_filter)
        if args.format == "json":
            print(json.dumps([e.to_dict() for e in entries], indent=2))
        else:
            print(_format_permission_list(entries))
        return int(ExitCode.SUCCESS)

    print("Specify --list or --info <PERMISSION>. Use --help for options.", file=sys.stderr)
    return int(ExitCode.USAGE_OR_INPUT_ERROR)


def _format_permission_list(entries: list[PermissionIntel]) -> str:
    lines = [
        f"Known Android Permissions ({len(entries)} entries):",
        "-" * 78,
    ]
    for e in entries:
        lines.append(
            f"[{e.base_risk.value:<8}] {e.identifier:<48} | {e.group} ({e.protection_level})"
        )
    return "\n".join(lines)


def _format_permission_detail(e: PermissionIntel) -> str:
    lines = [
        f"Identifier      : {e.identifier}",
        f"Short Name      : {e.short_name}",
        f"Human Name      : {e.human_name}",
        f"Base Risk       : {e.base_risk.value}",
        f"Protection Level: {e.protection_level}",
        f"Group           : {e.group}",
        f"Explanation     : {e.technical_explanation}",
        "Misuse Scenarios:",
        *[f"  - {m}" for m in e.misuse_scenarios],
        "Legitimate Use Cases:",
        *[f"  - {u}" for u in e.legitimate_use_cases],
        f"Android Version : {e.android_version_notes}",
        "References:",
        *[f"  - {r}" for r in e.references],
    ]
    return "\n".join(lines)
