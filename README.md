# apk-perm-audit

A defensive Android security auditing CLI tool that inspects `.apk` archives and standalone `AndroidManifest.xml` files (both **Android Binary XML / AXML** and **plain XML**) to extract permissions, inspect components, assess risks using explicit rules, and generate actionable Terminal, JSON, and HTML reports.

## Key Features

- **APK & Manifest Inspection**: Parses complete `.apk` archives (via bounded ZIP inspection) as well as standalone `AndroidManifest.xml` files.
- **Native Binary XML (AXML) + Plain XML Support**: Pure-Python, bounds-checked `ResChunk` / `RES_STRING_POOL` (UTF-8 and UTF-16LE) / `RES_XML_RESOURCE_MAP` / `Res_value` parser plus optional bounded `resources.arsc` application-label resolution.
- **Permission Intelligence Database**: Rich built-in knowledge base covering standard, dangerous, special-access, and privileged Android permissions (`READ_SMS`, `RECEIVE_SMS`, `SEND_SMS`, `READ_CONTACTS`, `WRITE_CONTACTS`, `READ_CALL_LOG`, `RECORD_AUDIO`, `CAMERA`, `ACCESS_FINE_LOCATION`, `ACCESS_BACKGROUND_LOCATION`, `SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`, `QUERY_ALL_PACKAGES`, `READ_EXTERNAL_STORAGE`, `MANAGE_EXTERNAL_STORAGE`, `BIND_ACCESSIBILITY_SERVICE`, and more) with technical explanations, misuse scenarios, legitimate use cases, Android version considerations, and official documentation links.
- **Balanced, Rule-Backed Risk Engine**:
  - Classifies risks into `INFO`, `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL` only when justified by explicit rules.
  - Does **not** mark every dangerous permission as malicious.
  - Detects duplicate declarations, unknown `android.permission.*` entries, custom `<permission>` declarations, weak `protectionLevel` settings, SDK compatibility gaps (`targetSdkVersion < 23`, `< 29`, `< 30`, `< 31`, `< 33`), application hardening flags (`debuggable`, `allowBackup`, `usesCleartextTraffic`), and exported/sensitive components (`AccessibilityService`, `DeviceAdminReceiver`, `NotificationListenerService`, `SMS_RECEIVED`, `BOOT_COMPLETED`, unprotected `ContentProvider`s).
- **Multiple Output Formats**: Human-readable terminal reports, machine-readable JSON reports, and self-contained XSS-escaped HTML5 reports.
- **Batch Scanning & CI Gating**: Recursively scan directories with `--recursive` and enforce risk gates via `--fail-on`.
- **Hardened Against Untrusted Inputs**: Enforces file size limits, ZIP entry limits, streaming decompression byte & compression-ratio caps (zip-bomb protection), AXML bounds/depth caps, and DTD/ENTITY rejection (XXE protection). Never executes APKs or uploads data externally.

## Installation

`apk-perm-audit` requires **Python 3.10+** and has **zero external runtime dependencies** (pure Python standard library).

```bash
# Editable install (from the project directory)
pip install --no-build-isolation -e .

# Or run directly without installation
PYTHONPATH=src python3 -m apk_perm_audit --help
```

## Usage

### Scan a single APK or AndroidManifest.xml

```bash
apk-perm-audit scan application.apk
apk-perm-audit scan AndroidManifest.xml
```

### Generate JSON or HTML reports

```bash
apk-perm-audit scan application.apk --format json
apk-perm-audit scan application.apk --format json --output report.json
apk-perm-audit scan application.apk --format html --output report.html
```

### Recursive batch scan and CI risk gating

```bash
apk-perm-audit scan ./apks --recursive
apk-perm-audit scan ./apks --recursive --format json --output batch.json --fail-on HIGH
```

### Explore the Permission Intelligence Database

```bash
apk-perm-audit permissions --list
apk-perm-audit permissions --list --group SMS
apk-perm-audit permissions --list --risk HIGH
apk-perm-audit permissions --info READ_SMS
apk-perm-audit permissions --info android.permission.BIND_ACCESSIBILITY_SERVICE --format json
```

### Version and Help

```bash
apk-perm-audit --version
apk-perm-audit --help
apk-perm-audit scan --help
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (or below `--fail-on` threshold) |
| `1` | Unexpected runtime or I/O error |
| `2` | Invalid CLI arguments or input path validation failure |
| `3` | Security limit exceeded (file size, zip bomb, XXE) or malformed APK/manifest |
| `4` | One or more scanned targets met or exceeded `--fail-on` risk level |
| `5` | Partial batch failure (some targets succeeded while others failed) |

## Configuration

You can supply a TOML or JSON config file with `--config path/to/config.toml`:

```toml
[apk_perm_audit]
max_apk_bytes = 536870912
max_manifest_bytes = 16777216
max_zip_entries = 50000
max_compression_ratio = 100.0
max_xml_depth = 128
fail_on_risk = "HIGH"
# custom_permissions_path = "custom_permissions.json"
```

## Sample Terminal Report Output

```text
==============================================================================
APK-PERM-AUDIT REPORT (v0.1.0)
==============================================================================
Target          : /path/to/sample.apk
Input Type      : APK (binary_axml)
SHA-256         : ...
Application Name: Sample App
Package Name    : com.example.clitest
Version         : 1.2.3 (code: 3)
Minimum SDK     : 24
Target SDK      : 34
Overall Risk    : [MEDIUM]
                  - Requests standard dangerous or moderate-impact capabilities (ACCESS_FINE_LOCATION) without critical risk amplifiers.

PERMISSION SUMMARY & RISK DISTRIBUTION
------------------------------------------------------------------------------
Total Declarations: 2 | Unique: 2 | Duplicates: 0 | Custom: 0 | Unknown: 0
Risk Distribution : CRITICAL: 0 | HIGH: 0 | MEDIUM: 1 | LOW: 0 | INFO: 1
```

## Sample JSON Report Excerpt

```json
{
  "tool_version": "0.1.0",
  "input_type": "apk",
  "package_name": "com.example.clitest",
  "version_code": "3",
  "version_name": "1.2.3",
  "sdk_info": {
    "min_sdk": 24,
    "target_sdk": 34,
    "max_sdk": null
  },
  "overall_risk": "MEDIUM",
  "total_permission_declarations": 2,
  "unique_permissions_count": 2,
  "analysis_scope_notes": [
    "Requested permissions (<uses-permission>) represent capabilities the app asks the OS for; manifest inspection alone does NOT prove whether those permissions are actively invoked in code or granted by the user at runtime."
  ]
}
```

## Limitations

- **Manifest-Only Static Analysis**: `apk-perm-audit` inspects `AndroidManifest.xml` (and optionally `resources.arsc` for app labels and ZIP entry inventory). It does **not** decompile `classes*.dex`, inspect native `.so` code, or observe runtime execution. Consequently, it cannot prove whether a requested permission is actively called in code.
- **APK Signature Verification**: Reports presence of v1 `META-INF/*.RSA|DSA|EC` files as metadata, but does not cryptographically verify APK v1/v2/v3/v4 signing certificates.
- **Custom/Vendor Permissions**: Non-AOSP permissions not declared in the built-in or user-supplied database are flagged for manual review rather than guessed.
