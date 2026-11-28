# Architecture

`apk-perm-audit` follows a strict layered architecture in `src/apk_perm_audit/` so that untrusted input handling, binary parsing, intelligence lookup, risk evaluation, and report rendering remain cleanly decoupled.

## Module Breakdown

```text
src/apk_perm_audit/
├── __init__.py            # Package version and public metadata
├── __main__.py            # `python -m apk_perm_audit` entry point
├── cli.py                 # Argument parsing, batch orchestration, exit code mapping
├── config.py              # AuditConfig dataclass, TOML/JSON loading, env overrides
├── logging_setup.py       # Stderr logging setup
├── errors.py              # Domain exceptions mapped to ExitCode values
├── models.py              # Typed dataclasses & RiskLevel ordering
├── apk_inspector.py       # Safe path validation, ZIP/APK inspection, bounded decompression, arsc label lookup
├── axml_parser.py         # Bounds-checked binary AXML & hardened plain XML parsers
├── permissions_db.py      # Modular permission knowledge base + custom JSON loader
├── analyzer.py            # Rule-based risk assessment & component/SDK analysis
└── reporters/
    ├── __init__.py        # Format dispatch (single and batch)
    ├── terminal.py        # Human-readable terminal output
    ├── json_reporter.py   # Deterministic JSON output
    └── html_reporter.py   # Self-contained, XSS-escaped HTML5 output
```

## Data Flow

1. **CLI & Config (`cli.py`, `config.py`)**: Loads `AuditConfig`, validates limits, configures logging, and discovers `.apk` or `AndroidManifest.xml` targets.
2. **Untrusted Input Inspection (`apk_inspector.py`)**:
   - Validates path existence, symlink policy, and maximum file size (`max_apk_bytes`).
   - Streams SHA-256 without loading the entire APK into memory.
   - Opens ZIP archives in read-only mode, enforces `max_zip_entries`, and decompresses `AndroidManifest.xml` (and optionally `resources.arsc`) in 64 KiB chunks while enforcing `max_manifest_bytes` and `max_compression_ratio`.
3. **Manifest Parsing (`axml_parser.py`)**:
   - Auto-detects Binary AXML (`RES_XML_TYPE` `0x0003`) vs plain XML.
   - Binary AXML mode parses `RES_STRING_POOL_TYPE` (UTF-8 and UTF-16LE), `RES_XML_RESOURCE_MAP_TYPE`, namespaces, element trees, and typed attribute values (`Res_value`), including `protectionLevel` and `usesPermissionFlags` bitmasks.
   - Plain XML mode rejects `<!DOCTYPE` / `<!ENTITY` declarations prior to `ElementTree` parsing and enforces `max_xml_depth` and `max_xml_elements`.
   - Both paths produce an identical `ParsedManifest` model.
4. **Analysis & Risk Engine (`analyzer.py`, `permissions_db.py`)**:
   - Joins `<uses-permission>` and `<uses-permission-sdk-23>` entries against `PermissionDatabase`.
   - Identifies duplicates, unknown AOSP permissions, custom/vendor permissions, and `<permission>` declarations.
   - Evaluates SDK compatibility (`minSdkVersion`, `targetSdkVersion`), `<application>` hardening flags, and exported/sensitive components.
   - Applies explicit rules (`RULE-*`) to compute `SecurityFinding` items and the overall `RiskLevel`.
5. **Reporting (`reporters/`)**: Renders `AuditReport` (or batch results) into Terminal, JSON, or HTML5.
