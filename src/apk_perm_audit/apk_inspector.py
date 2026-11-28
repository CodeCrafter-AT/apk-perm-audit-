"""Untrusted APK and standalone AndroidManifest.xml inspection layer."""

from __future__ import annotations

import hashlib
import os
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

from apk_perm_audit.axml_parser import (
    RES_STRING_POOL_TYPE,
    RES_TABLE_TYPE,
    decode_string_pool,
    is_binary_axml,
    parse_manifest_bytes,
)
from apk_perm_audit.config import AuditConfig
from apk_perm_audit.errors import (
    ApkInspectionError,
    InputValidationError,
    SecurityLimitError,
)
from apk_perm_audit.logging_setup import get_logger
from apk_perm_audit.models import ApkMetadata, ParsedManifest

logger = get_logger("apk_inspector")

_READ_CHUNK_BYTES = 64 * 1024  # 64 KiB bounded streaming buffer
_ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x01\x02")


@dataclass
class InspectionResult:
    """Output of safe APK or standalone manifest inspection."""

    metadata: ApkMetadata
    manifest: ParsedManifest


def inspect_target(path: Path, config: AuditConfig | None = None) -> InspectionResult:
    """Safely inspect an APK file or standalone AndroidManifest.xml without execution."""
    cfg = config or AuditConfig()
    validated_path = _validate_input_path(path, cfg)

    file_size = validated_path.stat().st_size
    if file_size == 0:
        raise InputValidationError(f"Input file is empty: {validated_path}")
    if file_size > cfg.max_apk_bytes:
        raise SecurityLimitError(
            f"Input file size ({file_size} bytes) exceeds max_apk_bytes ({cfg.max_apk_bytes} bytes)"
        )

    sha256 = _compute_sha256(validated_path)
    with validated_path.open("rb") as fh:
        prefix = fh.read(16)

    is_zip = prefix.startswith(_ZIP_MAGIC_PREFIXES)
    if is_zip or validated_path.suffix.lower() == ".apk":
        if not is_zip:
            raise ApkInspectionError(
                f"File {validated_path.name} has .apk extension but is not a valid ZIP/APK archive"
            )
        return _inspect_apk_archive(validated_path, file_size, sha256, cfg)

    return _inspect_standalone_manifest(validated_path, file_size, sha256, cfg)


def discover_scan_targets(target: Path, recursive: bool, config: AuditConfig) -> list[Path]:
    """Collect APK and AndroidManifest.xml targets from a file or directory."""
    if not target.exists():
        raise InputValidationError(f"Target path does not exist: {target}")

    if target.is_symlink() and not config.follow_symlinks:
        raise InputValidationError(f"Refusing to follow symlink target: {target}")

    if target.is_file():
        return [target]

    if not target.is_dir():
        raise InputValidationError(f"Target path is neither a regular file nor directory: {target}")

    discovered: list[Path] = []
    if recursive:
        for root, dirs, files in os.walk(target, followlinks=config.follow_symlinks):
            dirs.sort()
            for fname in sorted(files):
                fpath = Path(root) / fname
                if _is_supported_target_name(fpath):
                    if fpath.is_symlink() and not config.follow_symlinks:
                        continue
                    discovered.append(fpath)
    else:
        for entry in sorted(target.iterdir()):
            if entry.is_symlink() and not config.follow_symlinks:
                continue
            if entry.is_file() and _is_supported_target_name(entry):
                discovered.append(entry)

    if not discovered:
        raise InputValidationError(f"No APK or AndroidManifest.xml files found in {target}")
    return discovered


def _is_supported_target_name(path: Path) -> bool:
    low = path.name.lower()
    return low.endswith(".apk") or low == "androidmanifest.xml"


def _validate_input_path(path: Path, cfg: AuditConfig) -> Path:
    if not path.exists():
        raise InputValidationError(f"Input file does not exist: {path}")
    if path.is_symlink() and not cfg.follow_symlinks:
        raise InputValidationError(f"Refusing symlink input (follow_symlinks=False): {path}")
    if not path.is_file():
        raise InputValidationError(f"Input path is not a regular file: {path}")
    return path.resolve()


def _compute_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(_READ_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def _inspect_standalone_manifest(
    path: Path, file_size: int, sha256: str, cfg: AuditConfig
) -> InspectionResult:
    if file_size > cfg.max_manifest_bytes:
        raise SecurityLimitError(
            f"Standalone manifest size ({file_size} bytes) exceeds max_manifest_bytes ({cfg.max_manifest_bytes})"
        )

    raw_bytes = path.read_bytes()
    manifest = parse_manifest_bytes(raw_bytes, cfg)
    metadata = ApkMetadata(
        input_type="manifest",
        file_path=str(path),
        file_size=file_size,
        sha256=sha256,
        manifest_format=manifest.manifest_format,
        manifest_size=len(raw_bytes),
    )
    return InspectionResult(metadata=metadata, manifest=manifest)


def _inspect_apk_archive(
    path: Path, file_size: int, sha256: str, cfg: AuditConfig
) -> InspectionResult:
    try:
        with zipfile.ZipFile(path, mode="r") as zf:
            infos = zf.infolist()
            if len(infos) > cfg.max_zip_entries:
                raise SecurityLimitError(
                    f"APK ZIP entry count ({len(infos)}) exceeds max_zip_entries ({cfg.max_zip_entries})"
                )

            manifest_info: zipfile.ZipInfo | None = None
            resources_info: zipfile.ZipInfo | None = None
            dex_files: list[str] = []
            native_abis: set[str] = set()
            v1_sigs: list[str] = []

            for info in infos:
                name = info.filename
                if name == "AndroidManifest.xml":
                    manifest_info = info
                elif name == "resources.arsc":
                    resources_info = info
                elif name.startswith("classes") and name.endswith(".dex") and "/" not in name:
                    dex_files.append(name)
                elif name.startswith("lib/") and name.count("/") >= 2:
                    abi = name.split("/", 2)[1]
                    if abi:
                        native_abis.add(abi)
                elif name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                    v1_sigs.append(name)

            if manifest_info is None:
                raise ApkInspectionError("APK archive does not contain root AndroidManifest.xml")

            manifest_bytes = _read_zip_member_bounded(
                zf,
                manifest_info,
                max_bytes=cfg.max_manifest_bytes,
                max_ratio=cfg.max_compression_ratio,
            )
            manifest = parse_manifest_bytes(manifest_bytes, cfg)

            # Best-effort bounded label resolution from resources.arsc if @0x7f...
            if (
                cfg.resolve_resource_labels
                and resources_info is not None
                and manifest.application.label
                and manifest.application.label.startswith("@0x")
            ):
                try:
                    arsc_bytes = _read_zip_member_bounded(
                        zf,
                        resources_info,
                        max_bytes=cfg.max_resources_bytes,
                        max_ratio=cfg.max_compression_ratio,
                    )
                    resolved = _try_resolve_arsc_label(
                        arsc_bytes, manifest.application.label, cfg.max_string_pool_entries
                    )
                    if resolved:
                        manifest.application.resolved_label = resolved
                except SecurityLimitError:
                    logger.debug("Skipping resources.arsc label resolution due to size/ratio limit")
                except Exception as exc:
                    logger.debug("Non-fatal resources.arsc resolution skip: %s", exc)

            metadata = ApkMetadata(
                input_type="apk",
                file_path=str(path),
                file_size=file_size,
                sha256=sha256,
                manifest_format=manifest.manifest_format,
                manifest_size=len(manifest_bytes),
                zip_entry_count=len(infos),
                has_dex=len(dex_files) > 0,
                dex_files=sorted(dex_files),
                native_abis=sorted(native_abis),
                v1_signature_files=sorted(v1_sigs),
                has_resources_arsc=resources_info is not None,
            )
            return InspectionResult(metadata=metadata, manifest=manifest)
    except (SecurityLimitError, ApkInspectionError):
        raise
    except zipfile.BadZipFile as exc:
        raise ApkInspectionError(f"Corrupt or invalid APK/ZIP archive {path.name}: {exc}") from exc
    except Exception as exc:
        raise ApkInspectionError(f"Failed to inspect APK {path.name}: {exc}") from exc


def _read_zip_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    max_bytes: int,
    max_ratio: float,
) -> bytes:
    """Decompress a single ZIP entry in bounded chunks to defeat zip bombs."""
    if info.file_size > max_bytes:
        raise SecurityLimitError(
            f"Archive member '{info.filename}' declared size ({info.file_size} bytes) exceeds limit ({max_bytes} bytes)"
        )
    if info.compress_size > 0:
        declared_ratio = info.file_size / info.compress_size
        if declared_ratio > max_ratio:
            raise SecurityLimitError(
                f"Archive member '{info.filename}' compression ratio ({declared_ratio:.1f}x) exceeds limit ({max_ratio:.1f}x)"
            )

    chunks: list[bytes] = []
    total_read = 0
    with zf.open(info, mode="r") as member_fh:
        while chunk := member_fh.read(_READ_CHUNK_BYTES):
            total_read += len(chunk)
            if total_read > max_bytes:
                raise SecurityLimitError(
                    f"Archive member '{info.filename}' decompressed size exceeded limit ({max_bytes} bytes)"
                )
            if info.compress_size > 0 and (total_read / info.compress_size) > max_ratio:
                raise SecurityLimitError(
                    f"Archive member '{info.filename}' actual compression ratio exceeded limit ({max_ratio:.1f}x)"
                )
            chunks.append(chunk)

    return b"".join(chunks)


def _try_resolve_arsc_label(
    arsc_bytes: bytes, ref_label: str, max_string_pool_entries: int
) -> str | None:
    """Resolve an @0xPPTTEEEE resource ID to a string value from resources.arsc if simple."""
    try:
        res_id = int(ref_label[1:], 16)
    except ValueError:
        return None

    if len(arsc_bytes) < 12:
        return None
    chunk_type, header_size, total_size = struct.unpack_from("<HHI", arsc_bytes, 0)
    if chunk_type != RES_TABLE_TYPE or header_size < 12 or total_size > len(arsc_bytes):
        return None

    pos = header_size
    if pos + 8 > total_size:
        return None
    pool_type, _pool_hdr, pool_size = struct.unpack_from("<HHI", arsc_bytes, pos)
    if pool_type != RES_STRING_POOL_TYPE:
        return None

    global_pool = decode_string_pool(arsc_bytes, pos, pool_size, max_string_pool_entries)
    pos += pool_size

    pkg_id = (res_id >> 24) & 0xFF
    type_id = (res_id >> 16) & 0xFF
    entry_id = res_id & 0xFFFF

    # Walk ResTable_package chunks (0x0200)
    while pos + 8 <= total_size:
        ctype, chdr, csize = struct.unpack_from("<HHI", arsc_bytes, pos)
        if csize < 8 or pos + csize > total_size:
            break
        if ctype == 0x0200 and chdr >= 288:
            cur_pkg_id = struct.unpack_from("<I", arsc_bytes, pos + 8)[0]
            if cur_pkg_id == pkg_id:
                return _scan_arsc_package(arsc_bytes, pos, chdr, csize, type_id, entry_id, global_pool)
        pos += csize
    return None


def _scan_arsc_package(
    data: bytes,
    pkg_pos: int,
    pkg_hdr: int,
    pkg_size: int,
    target_type_id: int,
    target_entry_id: int,
    global_pool: list[str],
) -> str | None:
    pos = pkg_pos + pkg_hdr
    end = pkg_pos + pkg_size
    while pos + 8 <= end:
        ctype, chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > end:
            break
        # RES_TABLE_TYPE_TYPE == 0x0201
        if ctype == 0x0201 and chdr >= 20:
            t_id = data[pos + 8]
            entry_count, entries_start = struct.unpack_from("<II", data, pos + 12)
            if t_id == target_type_id and target_entry_id < entry_count:
                offsets_base = pos + chdr
                if offsets_base + (target_entry_id + 1) * 4 <= pos + csize:
                    entry_rel = struct.unpack_from("<I", data, offsets_base + target_entry_id * 4)[0]
                    if entry_rel != 0xFFFFFFFF:
                        entry_pos = pos + entries_start + entry_rel
                        if entry_pos + 16 <= pos + csize:
                            entry_size, flags, _key = struct.unpack_from("<HHI", data, entry_pos)
                            # Non-complex entry (flags & 0x0001 == 0) has Res_value right after ResTable_entry (8 bytes)
                            if (flags & 0x0001) == 0 and entry_size >= 8 and entry_pos + entry_size + 8 <= pos + csize:
                                val_pos = entry_pos + entry_size
                                _vsize, _vres0, vtype, vdata = struct.unpack_from("<HBBI", data, val_pos)
                                if vtype == 0x03 and 0 <= vdata < len(global_pool):
                                    return global_pool[vdata]
        pos += csize
    return None


def is_probably_binary_manifest(data: bytes) -> bool:
    """Expose binary AXML detection helper."""
    return is_binary_axml(data)
