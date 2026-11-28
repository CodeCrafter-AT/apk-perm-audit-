# Security Policy and Threat Model

## Purpose

`apk-perm-audit` is a defensive static auditing tool designed to inspect untrusted `.apk` archives and `AndroidManifest.xml` files.

## Threat Model & Defensive Controls

1. **Zero Execution**: Scanned APKs, DEX bytecode, native libraries, and manifests are never executed, loaded into a JVM/ART runtime, or dynamically invoked.
2. **Zip-Bomb & Decompression Exhaustion Protection**:
   - Input file size is checked before reading (`max_apk_bytes`, default 512 MiB).
   - ZIP archive entry count is bounded (`max_zip_entries`, default 50,000).
   - `AndroidManifest.xml` and `resources.arsc` are decompressed in bounded 64 KiB chunks, enforcing both declared and actual decompressed size caps (`max_manifest_bytes`, default 16 MiB) and compression ratio limits (`max_compression_ratio`, default 100.0x).
   - Files are inspected directly in memory without extracting archive contents to disk, preventing Zip Slip / path traversal writes.
3. **Malformed Binary AXML Resilience**:
   - Every `ResChunk_header`, string-pool offset, resource-map index, attribute table boundary, and element nesting depth is bounds-checked before slicing or unpacking.
   - Excessive chunk counts (`max_axml_chunks`), string pool counts (`max_string_pool_entries`), or element counts (`max_xml_elements`) raise `SecurityLimitError`.
4. **XML External Entity (XXE) & Entity Expansion Defense**:
   - Plain XML parsing rejects `<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, and `<!NOTATION` declarations before calling the XML parser.
   - Nesting depth (`max_xml_depth`) and total element count (`max_xml_elements`) are strictly enforced.
5. **HTML Report XSS Prevention**:
   - All untrusted manifest strings (`package_name`, `android:label`, permission names, component names, error messages) are escaped with `html.escape(..., quote=True)` in HTML reports.
6. **Zero External Network Activity & Minimal Supply Chain**:
   - `apk-perm-audit` never uploads APKs, manifests, hashes, or reports externally.
   - Core runtime uses only the Python standard library (`dependencies = []`).
7. **Symlink Protection**:
   - Symlinks are rejected by default (`follow_symlinks = False`) unless explicitly opted in via `--follow-symlinks` or config.

## Reporting Security Issues

If you discover a parser crash, bypass of resource limits, or output escaping flaw, please open a minimal reproducible issue or private security advisory with a sanitized proof-of-concept manifest.
