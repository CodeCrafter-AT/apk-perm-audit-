# Changelog

All notable changes to `apk-perm-audit` will be documented in this file.

## [0.1.0] - 2026-11-27

### Added
- Initial release of `apk-perm-audit`.
- Bounded APK ZIP inspection (`apk_inspector.py`) with file size, entry count, decompressed byte, and compression-ratio limits.
- Pure-Python Android Binary XML (AXML) parser supporting UTF-8 and UTF-16LE string pools, resource map attribute resolution, typed values, `protectionLevel` and `usesPermissionFlags` decoding, and optional `resources.arsc` app label lookup.
- Hardened plain `AndroidManifest.xml` parser rejecting DTD/ENTITY declarations (XXE defense) and enforcing XML depth/element caps.
- Modular Permission Intelligence Database covering 45+ Android permissions including `READ_SMS`, `RECEIVE_SMS`, `SEND_SMS`, `READ_CONTACTS`, `WRITE_CONTACTS`, `READ_CALL_LOG`, `RECORD_AUDIO`, `CAMERA`, `ACCESS_FINE_LOCATION`, `ACCESS_BACKGROUND_LOCATION`, `SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`, `QUERY_ALL_PACKAGES`, `READ_EXTERNAL_STORAGE`, `MANAGE_EXTERNAL_STORAGE`, `BIND_ACCESSIBILITY_SERVICE`, and custom JSON permission overrides.
- Static Analysis & Risk Engine detecting duplicate, unknown, custom, and declared permissions, SDK compatibility gaps, application flags, and exported/sensitive components with explicit `RULE-*` justifications.
- Terminal, JSON, and XSS-escaped HTML5 report generators for single and recursive batch scans.
- CLI with `scan`, `permissions --list/--info`, `--fail-on`, `--config`, and explicit exit codes.
- Comprehensive unit and integration test suite using purpose-built binary AXML, `resources.arsc`, and APK test fixtures.
