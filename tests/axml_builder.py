"""Purpose-built Android Binary XML (AXML) and resources.arsc binary fixture builder."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from typing import Any

from apk_perm_audit.axml_parser import (
    ANDROID_NS,
    RES_STRING_POOL_TYPE,
    RES_TABLE_TYPE,
    RES_XML_END_ELEMENT_TYPE,
    RES_XML_END_NAMESPACE_TYPE,
    RES_XML_RESOURCE_MAP_TYPE,
    RES_XML_START_ELEMENT_TYPE,
    RES_XML_START_NAMESPACE_TYPE,
    RES_XML_TYPE,
    TYPE_INT_BOOLEAN,
    TYPE_INT_DEC,
    TYPE_REFERENCE,
    TYPE_STRING,
    UTF8_FLAG,
)


def _encode_utf8_len(val: int) -> bytes:
    if val < 0x80:
        return bytes([val])
    return bytes([0x80 | ((val >> 8) & 0x7F), val & 0xFF])


def build_string_pool(strings: list[str], utf8: bool = True) -> bytes:
    """Encode a valid Android RES_STRING_POOL_TYPE chunk (UTF-8 or UTF-16LE)."""
    offsets: list[int] = []
    blob = bytearray()
    for s in strings:
        offsets.append(len(blob))
        if utf8:
            u8 = s.encode("utf-8")
            u16_len = len(s.encode("utf-16-le")) // 2
            blob.extend(_encode_utf8_len(u16_len))
            blob.extend(_encode_utf8_len(len(u8)))
            blob.extend(u8)
            blob.append(0)
        else:
            u16 = s.encode("utf-16-le")
            u16_len = len(u16) // 2
            blob.extend(struct.pack("<H", u16_len))
            blob.extend(u16)
            blob.extend(b"\x00\x00")

    while len(blob) % 4 != 0:
        blob.append(0)

    header_size = 28
    strings_start = header_size + len(strings) * 4
    total_size = strings_start + len(blob)
    flags = UTF8_FLAG if utf8 else 0

    header = struct.pack(
        "<HHIIIIII",
        RES_STRING_POOL_TYPE,
        header_size,
        total_size,
        len(strings),
        0,
        flags,
        strings_start,
        0,
    )
    offset_bytes = b"".join(struct.pack("<I", off) for off in offsets)
    return header + offset_bytes + bytes(blob)


def build_axml_manifest(
    elements: list[tuple[str, dict[str, tuple[int, Any]], list[Any]]],
    utf8: bool = True,
    resource_map: dict[str, int] | None = None,
    strip_mapped_attr_names: bool = False,
) -> bytes:
    """Build a binary AXML file from a nested element tree.

    Each element is ``(tag, {attr_key: (val_type, val)}, children)`` where ``attr_key``
    may be ``"android:name"`` or ``"package"``.
    """
    string_list: list[str] = []
    string_idx: dict[str, int] = {}

    def intern(s: str) -> int:
        if s not in string_idx:
            string_idx[s] = len(string_list)
            string_list.append(s)
        return string_idx[s]

    # Place resource-mapped attribute names first so resource map indices align 1:1
    rmap = resource_map or {}
    res_ids: list[int] = []
    for attr_name, rid in rmap.items():
        intern("" if strip_mapped_attr_names else attr_name)
        res_ids.append(rid)

    ns_prefix_idx = intern("android")
    ns_uri_idx = intern(ANDROID_NS)

    def collect_strings(node: tuple[str, dict[str, tuple[int, Any]], list[Any]]) -> None:
        tag, attrs, children = node
        intern(tag)
        for k, (vtype, vval) in attrs.items():
            short = k.split(":", 1)[1] if k.startswith("android:") else k
            if not (strip_mapped_attr_names and short in rmap):
                intern(short)
            if vtype == TYPE_STRING:
                intern(str(vval))
        for ch in children:
            collect_strings(ch)

    for el in elements:
        collect_strings(el)

    chunks = bytearray()
    chunks.extend(build_string_pool(string_list, utf8=utf8))

    if res_ids:
        rmap_size = 8 + len(res_ids) * 4
        chunks.extend(struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, rmap_size))
        chunks.extend(b"".join(struct.pack("<I", r) for r in res_ids))

    # Start namespace
    chunks.extend(
        struct.pack("<HHIIiii", RES_XML_START_NAMESPACE_TYPE, 16, 24, 1, -1, ns_prefix_idx, ns_uri_idx)
    )

    def emit_node(node: tuple[str, dict[str, tuple[int, Any]], list[Any]], line: int) -> None:
        tag, attrs, children = node
        tag_idx = string_idx[tag]
        attr_entries = bytearray()
        for k, (vtype, vval) in attrs.items():
            if k.startswith("android:"):
                ans = ns_uri_idx
                short = k.split(":", 1)[1]
            else:
                ans = -1
                short = k
            if strip_mapped_attr_names and short in rmap:
                aname_idx = list(rmap.keys()).index(short)
            else:
                aname_idx = string_idx[short]
            if vtype == TYPE_STRING:
                raw_idx = string_idx[str(vval)]
                data_val = raw_idx
            elif vtype == TYPE_INT_BOOLEAN:
                raw_idx = -1
                data_val = 1 if vval else 0
            elif vtype in (TYPE_INT_DEC, TYPE_REFERENCE):
                raw_idx = -1
                data_val = int(vval) & 0xFFFFFFFF
            else:
                raw_idx = -1
                data_val = int(vval) & 0xFFFFFFFF

            attr_entries.extend(
                struct.pack("<iiiHBBI", ans, aname_idx, raw_idx, 8, 0, vtype, data_val)
            )

        chunk_size = 16 + 20 + len(attr_entries)
        chunks.extend(
            struct.pack(
                "<HHIIiiiHHHHHH",
                RES_XML_START_ELEMENT_TYPE,
                16,
                chunk_size,
                line,
                -1,
                -1,
                tag_idx,
                20,  # attributeStart
                20,  # attributeSize
                len(attrs),
                0,
                0,
                0,
            )
        )
        chunks.extend(attr_entries)

        for idx, ch in enumerate(children, start=1):
            emit_node(ch, line + idx)

        chunks.extend(
            struct.pack("<HHIIiii", RES_XML_END_ELEMENT_TYPE, 16, 24, line, -1, -1, tag_idx)
        )

    for el in elements:
        emit_node(el, 2)

    chunks.extend(
        struct.pack("<HHIIiii", RES_XML_END_NAMESPACE_TYPE, 16, 24, 99, -1, ns_prefix_idx, ns_uri_idx)
    )

    total_size = 8 + len(chunks)
    return struct.pack("<HHI", RES_XML_TYPE, 8, total_size) + bytes(chunks)


def build_minimal_resources_arsc(strings: list[str], pkg_id: int = 0x7F, type_id: int = 1) -> bytes:
    """Build a minimal RES_TABLE_TYPE resources.arsc resolving @0x7f010000.. strings."""
    global_pool = build_string_pool(strings, utf8=True)
    # Minimal ResTable_type chunk (0x0201)
    entry_count = len(strings)
    type_hdr_size = 20
    offsets_size = entry_count * 4
    entries_start = type_hdr_size + offsets_size
    entries_blob = bytearray()
    offsets_blob = bytearray()
    for idx in range(entry_count):
        offsets_blob.extend(struct.pack("<I", len(entries_blob)))
        # ResTable_entry (size=8, flags=0, key=idx) + Res_value (size=8, res0=0, type=STRING, data=idx)
        entries_blob.extend(struct.pack("<HHIHBBI", 8, 0, idx, 8, 0, TYPE_STRING, idx))
    type_chunk_size = entries_start + len(entries_blob)
    type_chunk = (
        struct.pack(
            "<HHIBBBBII",
            0x0201,
            type_hdr_size,
            type_chunk_size,
            type_id,
            0,
            0,
            0,
            entry_count,
            entries_start,
        )
        + bytes(offsets_blob)
        + bytes(entries_blob)
    )

    # Minimal ResTable_package chunk (0x0200, headerSize=288)
    pkg_hdr_size = 288
    pkg_name = "com.example".encode("utf-16-le").ljust(256, b"\x00")
    pkg_chunk_size = pkg_hdr_size + len(type_chunk)
    pkg_hdr = (
        struct.pack("<HHII", 0x0200, pkg_hdr_size, pkg_chunk_size, pkg_id)
        + pkg_name
        + struct.pack("<IIIII", 0, 0, 0, 0, 0)
    )
    assert len(pkg_hdr) == 288
    pkg_chunk = pkg_hdr + type_chunk

    table_size = 12 + len(global_pool) + len(pkg_chunk)
    table_hdr = struct.pack("<HHII", RES_TABLE_TYPE, 12, table_size, 1)
    return table_hdr + global_pool + pkg_chunk


def write_test_apk(
    dest: Path,
    manifest_bytes: bytes,
    extra_files: dict[str, bytes] | None = None,
    compression: int = zipfile.ZIP_DEFLATED,
) -> Path:
    """Create a synthetic APK (ZIP) archive at ``dest``."""
    with zipfile.ZipFile(dest, mode="w", compression=compression) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes)
        for name, content in (extra_files or {}).items():
            zf.writestr(name, content)
    return dest
