"""Tests for APK inspection, decompression limits, and untrusted-input guards."""

from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from apk_perm_audit.apk_inspector import discover_scan_targets, inspect_target
from apk_perm_audit.axml_parser import TYPE_INT_DEC, TYPE_REFERENCE, TYPE_STRING
from apk_perm_audit.config import AuditConfig
from apk_perm_audit.errors import (
    ApkInspectionError,
    InputValidationError,
    SecurityLimitError,
)
from tests.axml_builder import (
    build_axml_manifest,
    build_minimal_resources_arsc,
    write_test_apk,
)


class TestApkInspectorAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_apk_with_axml_and_resources_label(self) -> None:
        axml = build_axml_manifest(
            [
                (
                    "manifest",
                    {
                        "package": (TYPE_STRING, "com.example.realapk"),
                        "android:versionCode": (TYPE_INT_DEC, 100),
                        "android:versionName": (TYPE_STRING, "3.0"),
                    },
                    [
                        (
                            "uses-sdk",
                            {
                                "android:minSdkVersion": (TYPE_INT_DEC, 26),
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
                            "application",
                            {"android:label": (TYPE_REFERENCE, 0x7F010000)},
                            [],
                        ),
                    ],
                )
            ],
            utf8=True,
        )
        arsc = build_minimal_resources_arsc(["Resolved App Name"])
        apk_path = write_test_apk(
            self.tmp_dir / "valid.apk",
            axml,
            extra_files={
                "resources.arsc": arsc,
                "classes.dex": b"dex\n035\x00",
                "lib/arm64-v8a/libnative.so": b"\x7fELF",
                "META-INF/CERT.RSA": b"sig",
            },
        )
        res = inspect_target(apk_path)
        self.assertEqual(res.metadata.input_type, "apk")
        self.assertEqual(res.metadata.manifest_format, "binary_axml")
        self.assertTrue(res.metadata.has_dex)
        self.assertEqual(res.metadata.native_abis, ["arm64-v8a"])
        self.assertEqual(res.metadata.v1_signature_files, ["META-INF/CERT.RSA"])
        self.assertEqual(res.manifest.application.resolved_label, "Resolved App Name")

    def test_invalid_apk_and_missing_manifest(self) -> None:
        bad_apk = self.tmp_dir / "not_a_zip.apk"
        bad_apk.write_bytes(b"THIS IS NOT A ZIP ARCHIVE")
        with self.assertRaises(ApkInspectionError):
            inspect_target(bad_apk)

        no_manifest_apk = self.tmp_dir / "no_manifest.apk"
        with zipfile.ZipFile(no_manifest_apk, "w") as zf:
            zf.writestr("classes.dex", b"dex\n035\x00")
        with self.assertRaises(ApkInspectionError):
            inspect_target(no_manifest_apk)

        empty_file = self.tmp_dir / "empty.apk"
        empty_file.write_bytes(b"")
        with self.assertRaises(InputValidationError):
            inspect_target(empty_file)

        with self.assertRaises(InputValidationError):
            inspect_target(self.tmp_dir / "does_not_exist.apk")

    def test_zip_bomb_compression_ratio_and_manifest_size_limits(self) -> None:
        # Highly compressible repetitive XML payload (~500 KB -> tiny compressed size)
        huge_xml = (
            "<manifest package='com.example.big'>"
            + ("<uses-permission android:name='android.permission.INTERNET'/>" * 10000)
            + "</manifest>"
        ).encode("utf-8")
        bomb_apk = write_test_apk(
            self.tmp_dir / "bomb.apk", huge_xml, compression=zipfile.ZIP_DEFLATED
        )

        # Low max_compression_ratio triggers SecurityLimitError
        cfg_ratio = AuditConfig(max_compression_ratio=5.0)
        with self.assertRaises(SecurityLimitError):
            inspect_target(bomb_apk, cfg_ratio)

        # Low max_manifest_bytes triggers SecurityLimitError
        cfg_size = AuditConfig(max_manifest_bytes=1024, max_compression_ratio=1000.0)
        with self.assertRaises(SecurityLimitError):
            inspect_target(bomb_apk, cfg_size)

    def test_max_apk_bytes_and_zip_entries_limits(self) -> None:
        axml = build_axml_manifest(
            [("manifest", {"package": (TYPE_STRING, "com.example.a")}, [])]
        )
        many_entries = {f"assets/f_{i}.txt": b"x" for i in range(25)}
        apk_path = write_test_apk(self.tmp_dir / "many.apk", axml, extra_files=many_entries)

        with self.assertRaises(SecurityLimitError):
            inspect_target(apk_path, AuditConfig(max_zip_entries=10))

        with self.assertRaises(SecurityLimitError):
            inspect_target(apk_path, AuditConfig(max_apk_bytes=100))

    def test_symlink_rejection_by_default(self) -> None:
        real = self.tmp_dir / "AndroidManifest.xml"
        real.write_text("<manifest package='com.example.s'><application/></manifest>", encoding="utf-8")
        link = self.tmp_dir / "link_manifest.xml"
        link.symlink_to(real)
        with self.assertRaises(InputValidationError):
            inspect_target(link, AuditConfig(follow_symlinks=False))

    def test_recursive_discovery(self) -> None:
        sub = self.tmp_dir / "nested"
        sub.mkdir()
        (self.tmp_dir / "a.apk").write_bytes(b"placeholder")
        (sub / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
        (sub / "ignore.txt").write_text("nope", encoding="utf-8")

        non_rec = discover_scan_targets(self.tmp_dir, recursive=False, config=AuditConfig())
        self.assertEqual([p.name for p in non_rec], ["a.apk"])

        rec = discover_scan_targets(self.tmp_dir, recursive=True, config=AuditConfig())
        self.assertEqual(len(rec), 2)


if __name__ == "__main__":
    unittest.main()
