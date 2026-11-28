"""Unit tests for binary AXML and hardened plain XML manifest parsing."""

from __future__ import annotations

import struct
import unittest

from apk_perm_audit.axml_parser import (
    TYPE_INT_BOOLEAN,
    TYPE_INT_DEC,
    TYPE_REFERENCE,
    TYPE_STRING,
    is_binary_axml,
    parse_manifest_bytes,
)
from apk_perm_audit.config import AuditConfig
from apk_perm_audit.errors import ManifestParseError, SecurityLimitError
from tests.axml_builder import build_axml_manifest


class TestAxmlParser(unittest.TestCase):
    def _sample_tree(self) -> list[tuple[str, dict[str, tuple[int, object]], list]]:
        return [
            (
                "manifest",
                {
                    "package": (TYPE_STRING, "com.example.audittest"),
                    "android:versionCode": (TYPE_INT_DEC, 42),
                    "android:versionName": (TYPE_STRING, "2.1.0"),
                },
                [
                    (
                        "uses-sdk",
                        {
                            "android:minSdkVersion": (TYPE_INT_DEC, 24),
                            "android:targetSdkVersion": (TYPE_INT_DEC, 34),
                        },
                        [],
                    ),
                    (
                        "uses-permission",
                        {"android:name": (TYPE_STRING, "android.permission.CAMERA")},
                        [],
                    ),
                    (
                        "uses-permission",
                        {
                            "android:name": (TYPE_STRING, "android.permission.READ_EXTERNAL_STORAGE"),
                            "android:maxSdkVersion": (TYPE_INT_DEC, 32),
                        },
                        [],
                    ),
                    (
                        "permission",
                        {
                            "android:name": (TYPE_STRING, "com.example.audittest.PERM_SYNC"),
                            "android:protectionLevel": (TYPE_INT_DEC, 0x02),  # signature
                        },
                        [],
                    ),
                    (
                        "application",
                        {
                            "android:label": (TYPE_STRING, "AuditTestApp"),
                            "android:debuggable": (TYPE_INT_BOOLEAN, False),
                            "android:allowBackup": (TYPE_INT_BOOLEAN, False),
                        },
                        [
                            (
                                "activity",
                                {
                                    "android:name": (TYPE_STRING, ".MainActivity"),
                                    "android:exported": (TYPE_INT_BOOLEAN, True),
                                },
                                [
                                    (
                                        "intent-filter",
                                        {},
                                        [
                                            (
                                                "action",
                                                {"android:name": (TYPE_STRING, "android.intent.action.MAIN")},
                                                [],
                                            )
                                        ],
                                    )
                                ],
                            ),
                            (
                                "service",
                                {
                                    "android:name": (TYPE_STRING, ".HelperService"),
                                    "android:exported": (TYPE_INT_BOOLEAN, False),
                                },
                                [],
                            ),
                        ],
                    ),
                ],
            )
        ]

    def test_parse_binary_axml_utf8(self) -> None:
        raw = build_axml_manifest(self._sample_tree(), utf8=True)
        self.assertTrue(is_binary_axml(raw))
        parsed = parse_manifest_bytes(raw)
        self.assertEqual(parsed.manifest_format, "binary_axml")
        self.assertEqual(parsed.package_name, "com.example.audittest")
        self.assertEqual(parsed.version_code, "42")
        self.assertEqual(parsed.version_name, "2.1.0")
        self.assertEqual(parsed.sdk_info.min_sdk, 24)
        self.assertEqual(parsed.sdk_info.target_sdk, 34)
        self.assertEqual(parsed.application.label, "AuditTestApp")
        self.assertFalse(parsed.application.debuggable)
        self.assertEqual(len(parsed.uses_permissions), 2)
        self.assertEqual(parsed.uses_permissions[1].max_sdk_version, 32)
        self.assertEqual(parsed.declared_permissions[0].protection_level, "signature")
        self.assertEqual(len(parsed.components), 2)
        self.assertTrue(parsed.components[0].effective_exported)
        self.assertFalse(parsed.components[1].effective_exported)

    def test_parse_binary_axml_utf16_and_resource_map(self) -> None:
        rmap = {
            "name": 0x01010003,
            "minSdkVersion": 0x0101020C,
            "targetSdkVersion": 0x01010270,
            "label": 0x01010001,
        }
        tree = [
            (
                "manifest",
                {"package": (TYPE_STRING, "com.example.utf16")},
                [
                    (
                        "uses-sdk",
                        {
                            "android:minSdkVersion": (TYPE_INT_DEC, 21),
                            "android:targetSdkVersion": (TYPE_INT_DEC, 33),
                        },
                        [],
                    ),
                    (
                        "uses-permission",
                        {"android:name": (TYPE_STRING, "android.permission.INTERNET")},
                        [],
                    ),
                    (
                        "application",
                        {"android:label": (TYPE_REFERENCE, 0x7F010000)},
                        [],
                    ),
                ],
            )
        ]
        raw = build_axml_manifest(
            tree, utf8=False, resource_map=rmap, strip_mapped_attr_names=True
        )
        parsed = parse_manifest_bytes(raw)
        self.assertEqual(parsed.package_name, "com.example.utf16")
        self.assertEqual(parsed.sdk_info.min_sdk, 21)
        self.assertEqual(parsed.sdk_info.target_sdk, 33)
        self.assertEqual(parsed.application.label, "@0x7f010000")
        self.assertEqual(parsed.uses_permissions[0].name, "android.permission.INTERNET")

    def test_parse_plain_xml_manifest(self) -> None:
        xml_text = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.plain"
    android:versionCode="7"
    android:versionName="1.0.7">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
    <uses-permission android:name="android.permission.RECORD_AUDIO" />
    <application android:label="Plain App">
        <receiver android:name=".MyReceiver">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED" />
            </intent-filter>
        </receiver>
    </application>
</manifest>
"""
        raw = xml_text.encode("utf-8")
        self.assertFalse(is_binary_axml(raw))
        parsed = parse_manifest_bytes(raw)
        self.assertEqual(parsed.manifest_format, "plain_xml")
        self.assertEqual(parsed.package_name, "com.example.plain")
        self.assertEqual(parsed.uses_permissions[0].name, "android.permission.RECORD_AUDIO")
        self.assertTrue(parsed.components[0].effective_exported)

    def test_reject_xxe_doctype_in_plain_xml(self) -> None:
        xxe = b"""<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<manifest package="com.evil"><application/></manifest>
"""
        with self.assertRaises(SecurityLimitError):
            parse_manifest_bytes(xxe)

    def test_reject_malformed_plain_xml_and_wrong_root(self) -> None:
        with self.assertRaises(ManifestParseError):
            parse_manifest_bytes(b"<manifest><broken></manifest>")
        with self.assertRaises(ManifestParseError):
            parse_manifest_bytes(b"<resources><string name='a'>b</string></resources>")

    def test_reject_truncated_and_corrupt_axml(self) -> None:
        valid = build_axml_manifest(self._sample_tree(), utf8=True)
        # Truncate mid-file
        with self.assertRaises(ManifestParseError):
            parse_manifest_bytes(valid[:24])

        # Corrupt declared root chunk size beyond actual length
        corrupt = bytearray(valid)
        struct.pack_into("<I", corrupt, 4, len(valid) + 500)
        with self.assertRaises(ManifestParseError):
            parse_manifest_bytes(bytes(corrupt))

    def test_enforce_depth_and_string_pool_limits(self) -> None:
        # Deeply nested plain XML
        depth = 40
        deep_xml = "<manifest>" + ("<a>" * depth) + ("</a>" * depth) + "</manifest>"
        cfg = AuditConfig(max_xml_depth=10)
        with self.assertRaises(SecurityLimitError):
            parse_manifest_bytes(deep_xml.encode("utf-8"), cfg)

        # String pool limit
        raw = build_axml_manifest(self._sample_tree(), utf8=True)
        cfg_pool = AuditConfig(max_string_pool_entries=2)
        with self.assertRaises(SecurityLimitError):
            parse_manifest_bytes(raw, cfg_pool)


if __name__ == "__main__":
    unittest.main()
