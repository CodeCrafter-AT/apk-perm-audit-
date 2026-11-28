"""Strict, bounds-checked Android Binary XML (AXML) and hardened plain XML parser."""

from __future__ import annotations

import re
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from apk_perm_audit.config import AuditConfig
from apk_perm_audit.errors import ManifestParseError, SecurityLimitError
from apk_perm_audit.models import (
    ApplicationFlags,
    ComponentInfo,
    DeclaredPermission,
    IntentFilterInfo,
    ParsedManifest,
    RawUsesPermission,
    SdkInfo,
    UsesFeatureInfo,
)

# Android ResChunk types
RES_NULL_TYPE = 0x0000
RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

# String pool flags
UTF8_FLAG = 1 << 8

# Res_value data types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12
TYPE_FIRST_COLOR_INT = 0x1C
TYPE_LAST_COLOR_INT = 0x1F

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Standard Android framework attribute resource IDs (0x0101xxxx)
ANDROID_ATTR_IDS: dict[int, str] = {
    0x01010001: "label",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000A: "permissionGroup",
    0x0101000B: "sharedUserId",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010011: "process",
    0x01010018: "authorities",
    0x0101001B: "grantUriPermissions",
    0x01010020: "description",
    0x01010026: "mimeType",
    0x01010027: "scheme",
    0x01010028: "host",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x01010272: "testOnly",
    0x01010280: "allowBackup",
    0x01010281: "required",
    0x010104EC: "usesCleartextTraffic",
    0x0101052B: "networkSecurityConfig",
    0x01010572: "compileSdkVersion",
    0x01010573: "compileSdkVersionCodename",
    0x01010603: "requestLegacyExternalStorage",
    0x01010644: "usesPermissionFlags",
}

_PROTECTION_BASE_MAP: dict[int, str] = {
    0: "normal",
    1: "dangerous",
    2: "signature",
    3: "signatureOrSystem",
}

_PROTECTION_FLAGS_MAP: tuple[tuple[int, str], ...] = (
    (0x10, "privileged"),
    (0x20, "development"),
    (0x40, "appop"),
    (0x80, "pre23"),
    (0x100, "installer"),
    (0x200, "verifier"),
    (0x400, "preinstalled"),
    (0x800, "setup"),
    (0x1000, "instant"),
    (0x2000, "runtime"),
    (0x4000, "oem"),
    (0x8000, "vendorPrivileged"),
    (0x10000, "textClassifier"),
    (0x40000, "configurator"),
    (0x80000, "incidentReportApprover"),
    (0x100000, "appPredictor"),
    (0x200000, "companion"),
    (0x400000, "retailDemo"),
    (0x800000, "recents"),
    (0x1000000, "role"),
    (0x2000000, "knownSigner"),
)

# Reject DTDs, entity declarations, and external entity references in plain XML
_UNSAFE_XML_PATTERN = re.compile(
    rb"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b", re.IGNORECASE
)


@dataclass
class _XmlNode:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list[_XmlNode] = field(default_factory=list)


def is_binary_axml(data: bytes) -> bool:
    """Detect whether raw manifest bytes start with Android Binary XML header."""
    if len(data) < 8:
        return False
    chunk_type, header_size, _ = struct.unpack_from("<HHI", data, 0)
    return chunk_type == RES_XML_TYPE and header_size >= 8


def parse_manifest_bytes(data: bytes, config: AuditConfig | None = None) -> ParsedManifest:
    """Parse AndroidManifest.xml bytes (either binary AXML or plain XML)."""
    cfg = config or AuditConfig()
    if not data:
        raise ManifestParseError("Manifest data is empty")
    if len(data) > cfg.max_manifest_bytes:
        raise SecurityLimitError(
            f"Manifest size {len(data)} exceeds max_manifest_bytes ({cfg.max_manifest_bytes})"
        )

    if is_binary_axml(data):
        root = _parse_axml_tree(data, cfg)
        manifest_format = "binary_axml"
    else:
        root = _parse_plain_xml_tree(data, cfg)
        manifest_format = "plain_xml"

    return _extract_manifest_model(root, manifest_format)


def decode_string_pool(data: bytes, pool_offset: int, pool_size: int, max_entries: int) -> list[str]:
    """Decode an Android RES_STRING_POOL_TYPE chunk with strict bounds checking."""
    if pool_size < 28 or pool_offset + pool_size > len(data):
        raise ManifestParseError("Truncated or invalid string pool chunk header")

    chunk_type, header_size, reported_size = struct.unpack_from("<HHI", data, pool_offset)
    if chunk_type != RES_STRING_POOL_TYPE or header_size < 28 or reported_size != pool_size:
        raise ManifestParseError("Invalid string pool header fields")

    string_count, style_count, flags, strings_start, styles_start = struct.unpack_from(
        "<IIIII", data, pool_offset + 8
    )

    if string_count > max_entries:
        raise SecurityLimitError(
            f"AXML string pool entry count {string_count} exceeds limit ({max_entries})"
        )
    if style_count > max_entries:
        raise SecurityLimitError(
            f"AXML string pool style count {style_count} exceeds limit ({max_entries})"
        )

    offsets_table_start = pool_offset + header_size
    offsets_table_end = offsets_table_start + (string_count * 4)
    pool_end = pool_offset + pool_size
    if offsets_table_end > pool_end:
        raise ManifestParseError("AXML string offset table exceeds chunk bounds")

    abs_strings_start = pool_offset + strings_start
    if abs_strings_start < offsets_table_end or abs_strings_start > pool_end:
        raise ManifestParseError("AXML stringsStart points outside valid chunk bounds")

    is_utf8 = bool(flags & UTF8_FLAG)
    strings: list[str] = []

    for idx in range(string_count):
        rel_offset = struct.unpack_from("<I", data, offsets_table_start + idx * 4)[0]
        str_pos = abs_strings_start + rel_offset
        if str_pos >= pool_end:
            raise ManifestParseError(f"AXML string offset {idx} out of bounds")

        if is_utf8:
            text = _read_utf8_pool_string(data, str_pos, pool_end)
        else:
            text = _read_utf16_pool_string(data, str_pos, pool_end)
        strings.append(text)

    return strings


def _read_utf8_pool_string(data: bytes, pos: int, limit: int) -> str:
    # Two varints: utf16_len then utf8_byte_len
    _, pos = _read_utf8_len(data, pos, limit)
    byte_len, pos = _read_utf8_len(data, pos, limit)
    if pos + byte_len > limit:
        raise ManifestParseError("AXML UTF-8 string extends beyond string pool bounds")
    raw = data[pos : pos + byte_len]
    return raw.decode("utf-8", errors="replace")


def _read_utf8_len(data: bytes, pos: int, limit: int) -> tuple[int, int]:
    if pos >= limit:
        raise ManifestParseError("Unexpected end of UTF-8 string length in AXML string pool")
    first = data[pos]
    pos += 1
    if first & 0x80:
        if pos >= limit:
            raise ManifestParseError("Truncated 2-byte UTF-8 string length in AXML string pool")
        second = data[pos]
        pos += 1
        return ((first & 0x7F) << 8) | second, pos
    return first, pos


def _read_utf16_pool_string(data: bytes, pos: int, limit: int) -> str:
    if pos + 2 > limit:
        raise ManifestParseError("Truncated UTF-16 string length in AXML string pool")
    u16_len = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if u16_len & 0x8000:
        if pos + 2 > limit:
            raise ManifestParseError("Truncated 4-byte UTF-16 string length in AXML string pool")
        low = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        u16_len = ((u16_len & 0x7FFF) << 16) | low
    byte_len = u16_len * 2
    if pos + byte_len > limit:
        raise ManifestParseError("AXML UTF-16 string extends beyond string pool bounds")
    raw = data[pos : pos + byte_len]
    return raw.decode("utf-16-le", errors="replace")


def _parse_axml_tree(data: bytes, cfg: AuditConfig) -> _XmlNode:
    total_len = len(data)
    if total_len < 8:
        raise ManifestParseError("AXML file too small")

    root_type, root_header_size, root_chunk_size = struct.unpack_from("<HHI", data, 0)
    if root_type != RES_XML_TYPE or root_header_size < 8:
        raise ManifestParseError("Invalid AXML root chunk header")
    if root_chunk_size < root_header_size or root_chunk_size > total_len:
        raise ManifestParseError(
            f"Invalid AXML declared size {root_chunk_size} (actual bytes: {total_len})"
        )

    pos = root_header_size
    limit = root_chunk_size
    strings: list[str] | None = None
    resource_ids: list[int] = []
    stack: list[_XmlNode] = []
    root_node: _XmlNode | None = None
    chunk_count = 0
    element_count = 0

    while pos < limit:
        chunk_count += 1
        if chunk_count > cfg.max_axml_chunks:
            raise SecurityLimitError(
                f"AXML chunk count exceeded limit ({cfg.max_axml_chunks})"
            )

        if pos + 8 > limit:
            raise ManifestParseError("Truncated AXML chunk header")

        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or header_size < 8 or chunk_size < header_size:
            raise ManifestParseError(
                f"Invalid AXML chunk sizes at offset {pos}: header={header_size}, size={chunk_size}"
            )
        chunk_end = pos + chunk_size
        if chunk_end > limit:
            raise ManifestParseError(
                f"AXML chunk at offset {pos} extends past document bounds"
            )

        if chunk_type == RES_STRING_POOL_TYPE:
            if strings is None:
                strings = decode_string_pool(
                    data, pos, chunk_size, cfg.max_string_pool_entries
                )
        elif chunk_type == RES_XML_RESOURCE_MAP_TYPE:
            map_start = pos + header_size
            count = (chunk_end - map_start) // 4
            if count > cfg.max_string_pool_entries:
                raise SecurityLimitError(
                    f"AXML resource map count {count} exceeds limit"
                )
            resource_ids = list(struct.unpack_from(f"<{count}I", data, map_start))
        elif chunk_type in (RES_XML_START_NAMESPACE_TYPE, RES_XML_END_NAMESPACE_TYPE, RES_XML_CDATA_TYPE):
            pass  # Namespace & CDATA chunks need no structural action for manifest fields
        elif chunk_type == RES_XML_START_ELEMENT_TYPE:
            if strings is None:
                raise ManifestParseError("AXML element encountered before string pool")
            if header_size < 16 or pos + header_size + 20 > chunk_end:
                raise ManifestParseError("Malformed AXML START_ELEMENT chunk")

            element_count += 1
            if element_count > cfg.max_xml_elements:
                raise SecurityLimitError(
                    f"AXML element count exceeded limit ({cfg.max_xml_elements})"
                )
            if len(stack) >= cfg.max_xml_depth:
                raise SecurityLimitError(
                    f"AXML nesting depth exceeded limit ({cfg.max_xml_depth})"
                )

            attr_ext_offset = pos + header_size
            _ns_idx, name_idx, attr_start, attr_size, attr_count, _, _, _ = struct.unpack_from(
                "<iiHHHHHH", data, attr_ext_offset
            )
            tag = _lookup_string(strings, name_idx, "element tag")
            if attr_count > 4096:
                raise SecurityLimitError(f"Excessive attribute count ({attr_count}) on <{tag}>")

            attrs_offset = attr_ext_offset + attr_start
            if attr_count > 0:
                if attr_size < 20:
                    raise ManifestParseError(f"Invalid AXML attributeSize {attr_size}")
                if attrs_offset < attr_ext_offset + 20 or attrs_offset + attr_count * attr_size > chunk_end:
                    raise ManifestParseError(f"AXML attributes out of bounds on <{tag}>")

            attrs: dict[str, str] = {}
            for i in range(attr_count):
                a_off = attrs_offset + i * attr_size
                a_ns, a_name_idx, a_raw_val, val_size, _res0, val_type, val_data = struct.unpack_from(
                    "<iiiHBBI", data, a_off
                )
                if val_size < 8:
                    raise ManifestParseError("Invalid Res_value size in AXML attribute")
                attr_name = _resolve_attr_name(strings, resource_ids, a_name_idx)
                is_android_ns = _is_android_ns(strings, a_ns, a_name_idx, resource_ids)
                attr_key = f"android:{attr_name}" if is_android_ns and not attr_name.startswith("android:") else attr_name
                attr_val = _decode_typed_value(
                    strings=strings,
                    attr_name=attr_name,
                    raw_value_idx=a_raw_val,
                    val_type=val_type,
                    val_data=val_data,
                )
                attrs[attr_key] = attr_val
                if attr_name not in attrs:
                    attrs.setdefault(attr_name, attr_val)

            node = _XmlNode(tag=tag, attrs=attrs)
            if stack:
                stack[-1].children.append(node)
            elif root_node is None:
                root_node = node
            stack.append(node)

        elif chunk_type == RES_XML_END_ELEMENT_TYPE:
            if pos + 24 > chunk_end:
                raise ManifestParseError("Malformed AXML END_ELEMENT chunk")
            if stack:
                stack.pop()
        else:
            # Unknown optional chunk types are safely skipped via validated chunk_size
            pass

        pos = chunk_end

    if root_node is None:
        raise ManifestParseError("AXML contained no XML elements")
    return root_node


def _lookup_string(strings: list[str], idx: int, role: str) -> str:
    if idx < 0 or idx >= len(strings):
        raise ManifestParseError(f"AXML {role} string index {idx} out of range (0..{len(strings)-1})")
    return strings[idx]


def _resolve_attr_name(strings: list[str], resource_ids: list[int], name_idx: int) -> str:
    if 0 <= name_idx < len(resource_ids):
        res_id = resource_ids[name_idx]
        if res_id in ANDROID_ATTR_IDS:
            return ANDROID_ATTR_IDS[res_id]
    if 0 <= name_idx < len(strings) and strings[name_idx]:
        return strings[name_idx]
    if 0 <= name_idx < len(resource_ids):
        return f"attr_0x{resource_ids[name_idx]:08x}"
    raise ManifestParseError(f"AXML attribute name index {name_idx} cannot be resolved")


def _is_android_ns(
    strings: list[str], ns_idx: int, name_idx: int, resource_ids: list[int]
) -> bool:
    if 0 <= ns_idx < len(strings) and strings[ns_idx] == ANDROID_NS:
        return True
    if 0 <= name_idx < len(resource_ids) and (resource_ids[name_idx] >> 24) == 0x01:
        return True
    return False


def _decode_typed_value(
    strings: list[str],
    attr_name: str,
    raw_value_idx: int,
    val_type: int,
    val_data: int,
) -> str:
    if val_type == TYPE_STRING:
        if 0 <= val_data < len(strings):
            return strings[val_data]
        if 0 <= raw_value_idx < len(strings):
            return strings[raw_value_idx]
        return ""
    if val_type == TYPE_INT_BOOLEAN:
        return "true" if val_data != 0 else "false"
    if val_type == TYPE_INT_DEC:
        signed_val = struct.unpack("<i", struct.pack("<I", val_data))[0]
        if attr_name == "protectionLevel":
            return _decode_protection_level(val_data)
        if attr_name == "usesPermissionFlags":
            return _decode_uses_permission_flags(val_data)
        return str(signed_val)
    if val_type == TYPE_INT_HEX:
        if attr_name == "protectionLevel":
            return _decode_protection_level(val_data)
        if attr_name == "usesPermissionFlags":
            return _decode_uses_permission_flags(val_data)
        return f"0x{val_data:x}"
    if val_type == TYPE_REFERENCE:
        return f"@0x{val_data:08x}"
    if val_type == TYPE_ATTRIBUTE:
        return f"?0x{val_data:08x}"
    if val_type == TYPE_FLOAT:
        fval = struct.unpack("<f", struct.pack("<I", val_data))[0]
        return str(fval)
    if TYPE_FIRST_COLOR_INT <= val_type <= TYPE_LAST_COLOR_INT:
        return f"#{val_data:08x}"
    if val_type == TYPE_NULL:
        if 0 <= raw_value_idx < len(strings):
            return strings[raw_value_idx]
        return ""
    if 0 <= raw_value_idx < len(strings):
        return strings[raw_value_idx]
    return f"0x{val_data:x}"


def _decode_protection_level(mask: int) -> str:
    base = mask & 0x0F
    parts = [_PROTECTION_BASE_MAP.get(base, f"0x{base:x}")]
    for bit, name in _PROTECTION_FLAGS_MAP:
        if mask & bit:
            parts.append(name)
    return "|".join(parts)


def _decode_uses_permission_flags(mask: int) -> str:
    flags: list[str] = []
    if mask & 0x00010000:
        flags.append("neverForLocation")
    if not flags and mask != 0:
        flags.append(f"0x{mask:x}")
    return "|".join(flags)


def _parse_plain_xml_tree(data: bytes, cfg: AuditConfig) -> _XmlNode:
    # Reject DTD/ENTITY declarations before XML parsing to prevent XXE / billion laughs
    head_sample = data[: min(len(data), 1024 * 1024)]
    if _UNSAFE_XML_PATTERN.search(head_sample) or _UNSAFE_XML_PATTERN.search(data):
        raise SecurityLimitError(
            "Plain XML manifest contains forbidden DTD/ENTITY declaration"
        )

    try:
        text = _decode_xml_bytes(data)
        et_root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ManifestParseError(f"Malformed plain XML manifest: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ManifestParseError(f"Invalid text encoding in plain XML manifest: {exc}") from exc

    counter = [0]
    return _convert_et_node(et_root, depth=1, counter=counter, cfg=cfg)


def _decode_xml_bytes(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    return data.decode("utf-8")


def _convert_et_node(
    elem: ET.Element, depth: int, counter: list[int], cfg: AuditConfig
) -> _XmlNode:
    if depth > cfg.max_xml_depth:
        raise SecurityLimitError(
            f"Plain XML nesting depth exceeded limit ({cfg.max_xml_depth})"
        )
    counter[0] += 1
    if counter[0] > cfg.max_xml_elements:
        raise SecurityLimitError(
            f"Plain XML element count exceeded limit ({cfg.max_xml_elements})"
        )

    tag = _strip_ns(elem.tag)
    attrs: dict[str, str] = {}
    for k, v in elem.attrib.items():
        if k.startswith(f"{{{ANDROID_NS}}}"):
            short = k[len(f"{{{ANDROID_NS}}}") :]
            attrs[f"android:{short}"] = v
            attrs.setdefault(short, v)
        else:
            short = _strip_ns(k)
            attrs[short] = v

    children = [
        _convert_et_node(child, depth=depth + 1, counter=counter, cfg=cfg)
        for child in elem
    ]
    return _XmlNode(tag=tag, attrs=attrs, children=children)


def _strip_ns(name: str) -> str:
    if name.startswith("{") and "}" in name:
        return name.split("}", 1)[1]
    return name


def _get_attr(attrs: dict[str, str], name: str) -> str | None:
    return attrs.get(f"android:{name}", attrs.get(name))


def _parse_int_attr(attrs: dict[str, str], name: str) -> int | None:
    raw = _get_attr(attrs, name)
    if raw is None or raw == "":
        return None
    try:
        return int(raw, 0)
    except ValueError:
        return None


def _parse_bool_attr(attrs: dict[str, str], name: str) -> bool | None:
    raw = _get_attr(attrs, name)
    if raw is None:
        return None
    low = raw.strip().lower()
    if low in ("true", "1"):
        return True
    if low in ("false", "0"):
        return False
    return None


def _extract_manifest_model(root: _XmlNode, manifest_format: str) -> ParsedManifest:
    if root.tag != "manifest":
        raise ManifestParseError(f"Root element must be <manifest>, got <{root.tag}>")

    warnings: list[str] = []
    package_name = root.attrs.get("package") or _get_attr(root.attrs, "package")
    version_code = _get_attr(root.attrs, "versionCode")
    version_name = _get_attr(root.attrs, "versionName")
    shared_user_id = _get_attr(root.attrs, "sharedUserId")

    sdk_info = SdkInfo(
        compile_sdk=_parse_int_attr(root.attrs, "compileSdkVersion"),
        compile_sdk_codename=_get_attr(root.attrs, "compileSdkVersionCodename"),
    )

    app_flags = ApplicationFlags()
    uses_permissions: list[RawUsesPermission] = []
    declared_permissions: list[DeclaredPermission] = []
    uses_features: list[UsesFeatureInfo] = []
    queries_packages: list[str] = []
    queries_actions: list[str] = []
    components: list[ComponentInfo] = []

    raw_components: list[tuple[str, _XmlNode]] = []

    for child in root.children:
        tag = child.tag
        if tag == "uses-sdk":
            sdk_info.min_sdk = _parse_int_attr(child.attrs, "minSdkVersion")
            sdk_info.target_sdk = _parse_int_attr(child.attrs, "targetSdkVersion")
            sdk_info.max_sdk = _parse_int_attr(child.attrs, "maxSdkVersion")
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            perm_name = _get_attr(child.attrs, "name")
            if perm_name:
                uses_permissions.append(
                    RawUsesPermission(
                        name=perm_name.strip(),
                        element_tag=tag,
                        max_sdk_version=_parse_int_attr(child.attrs, "maxSdkVersion"),
                        uses_permission_flags=_get_attr(child.attrs, "usesPermissionFlags"),
                    )
                )
            else:
                warnings.append(f"<{tag}> element missing android:name attribute")
        elif tag == "permission":
            perm_name = _get_attr(child.attrs, "name")
            if perm_name:
                declared_permissions.append(
                    DeclaredPermission(
                        name=perm_name.strip(),
                        protection_level=_get_attr(child.attrs, "protectionLevel"),
                        permission_group=_get_attr(child.attrs, "permissionGroup"),
                        label=_get_attr(child.attrs, "label"),
                        description=_get_attr(child.attrs, "description"),
                    )
                )
        elif tag == "uses-feature":
            feat_name = _get_attr(child.attrs, "name")
            if feat_name:
                req = _parse_bool_attr(child.attrs, "required")
                uses_features.append(
                    UsesFeatureInfo(name=feat_name.strip(), required=True if req is None else req)
                )
        elif tag == "queries":
            for qchild in child.children:
                if qchild.tag == "package":
                    qpkg = _get_attr(qchild.attrs, "name")
                    if qpkg:
                        queries_packages.append(qpkg)
                elif qchild.tag == "intent":
                    for sub in qchild.children:
                        if sub.tag == "action":
                            qact = _get_attr(sub.attrs, "name")
                            if qact:
                                queries_actions.append(qact)
        elif tag == "application":
            app_flags = ApplicationFlags(
                label=_get_attr(child.attrs, "label"),
                debuggable=_parse_bool_attr(child.attrs, "debuggable"),
                allow_backup=_parse_bool_attr(child.attrs, "allowBackup"),
                uses_cleartext_traffic=_parse_bool_attr(child.attrs, "usesCleartextTraffic"),
                network_security_config=_get_attr(child.attrs, "networkSecurityConfig"),
                request_legacy_external_storage=_parse_bool_attr(
                    child.attrs, "requestLegacyExternalStorage"
                ),
                test_only=_parse_bool_attr(child.attrs, "testOnly"),
            )
            for app_child in child.children:
                if app_child.tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                    raw_components.append((app_child.tag, app_child))

    for comp_type, comp_node in raw_components:
        components.append(
            _build_component_info(comp_type, comp_node, sdk_info.target_sdk)
        )

    return ParsedManifest(
        manifest_format=manifest_format,
        package_name=package_name,
        version_code=version_code,
        version_name=version_name,
        shared_user_id=shared_user_id,
        sdk_info=sdk_info,
        application=app_flags,
        uses_permissions=uses_permissions,
        declared_permissions=declared_permissions,
        uses_features=uses_features,
        queries_packages=queries_packages,
        queries_actions=queries_actions,
        components=components,
        parse_warnings=warnings,
    )


def _build_component_info(
    comp_type: str, node: _XmlNode, target_sdk: int | None
) -> ComponentInfo:
    name = _get_attr(node.attrs, "name") or "<unnamed>"
    exported = _parse_bool_attr(node.attrs, "exported")
    enabled_val = _parse_bool_attr(node.attrs, "enabled")
    enabled = True if enabled_val is None else enabled_val

    intent_filters: list[IntentFilterInfo] = []
    for child in node.children:
        if child.tag == "intent-filter":
            ifl = IntentFilterInfo()
            for sub in child.children:
                if sub.tag == "action":
                    act = _get_attr(sub.attrs, "name")
                    if act:
                        ifl.actions.append(act)
                elif sub.tag == "category":
                    cat = _get_attr(sub.attrs, "name")
                    if cat:
                        ifl.categories.append(cat)
                elif sub.tag == "data":
                    if scheme := _get_attr(sub.attrs, "scheme"):
                        ifl.data_schemes.append(scheme)
                    if host := _get_attr(sub.attrs, "host"):
                        ifl.data_hosts.append(host)
                    if mime := _get_attr(sub.attrs, "mimeType"):
                        ifl.data_mime_types.append(mime)
            intent_filters.append(ifl)

    if exported is True:
        effective_exported = True
        export_reason = "Explicitly declared android:exported=\"true\""
    elif exported is False:
        effective_exported = False
        export_reason = "Explicitly declared android:exported=\"false\""
    else:
        if intent_filters:
            effective_exported = True
            if target_sdk is not None and target_sdk >= 31:
                export_reason = (
                    "Has <intent-filter> without explicit android:exported "
                    "(invalid on targetSdk >= 31; treated conservatively as potentially exported)"
                )
            else:
                export_reason = (
                    "Implicitly exported via <intent-filter> without android:exported"
                )
        elif comp_type == "provider" and (target_sdk is None or target_sdk < 17):
            effective_exported = True
            export_reason = "ContentProvider defaults to exported on targetSdk < 17 or unknown SDK"
        else:
            effective_exported = False
            export_reason = "No <intent-filter> and no explicit android:exported=\"true\""

    return ComponentInfo(
        component_type=comp_type,
        name=name,
        exported=exported,
        effective_exported=effective_exported,
        export_reason=export_reason,
        enabled=enabled,
        permission=_get_attr(node.attrs, "permission"),
        read_permission=_get_attr(node.attrs, "readPermission"),
        write_permission=_get_attr(node.attrs, "writePermission"),
        authorities=_get_attr(node.attrs, "authorities"),
        grant_uri_permissions=bool(_parse_bool_attr(node.attrs, "grantUriPermissions")),
        process=_get_attr(node.attrs, "process"),
        intent_filters=intent_filters,
    )
