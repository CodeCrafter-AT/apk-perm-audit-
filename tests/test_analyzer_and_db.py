"""Unit and integration tests for PermissionDatabase and Analyzer risk engine."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from apk_perm_audit.analyzer import analyze_inspection
from apk_perm_audit.apk_inspector import inspect_target
from apk_perm_audit.models import RiskLevel
from apk_perm_audit.permissions_db import PermissionDatabase
from tests.axml_builder import write_test_apk


class TestPermissionDbAndAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_required_16_permissions_present_in_db(self) -> None:
        required = [
            "READ_SMS",
            "RECEIVE_SMS",
            "SEND_SMS",
            "READ_CONTACTS",
            "WRITE_CONTACTS",
            "READ_CALL_LOG",
            "RECORD_AUDIO",
            "CAMERA",
            "ACCESS_FINE_LOCATION",
            "ACCESS_BACKGROUND_LOCATION",
            "SYSTEM_ALERT_WINDOW",
            "REQUEST_INSTALL_PACKAGES",
            "QUERY_ALL_PACKAGES",
            "READ_EXTERNAL_STORAGE",
            "MANAGE_EXTERNAL_STORAGE",
            "BIND_ACCESSIBILITY_SERVICE",
        ]
        db = PermissionDatabase()
        for perm in required:
            entry = db.lookup(perm)
            self.assertIsNotNone(entry, f"Missing required permission {perm}")
            assert entry is not None
            self.assertTrue(entry.identifier.startswith("android.permission."))
            self.assertTrue(entry.technical_explanation)
            self.assertTrue(entry.misuse_scenarios)
            self.assertTrue(entry.legitimate_use_cases)
            self.assertTrue(entry.android_version_notes)
            self.assertTrue(entry.references)

    def test_custom_permissions_db_override(self) -> None:
        custom_json = self.tmp_dir / "custom_perms.json"
        custom_json.write_text(
            json.dumps(
                [
                    {
                        "identifier": "com.acme.permission.READ_VAULT",
                        "human_name": "Read Acme Vault",
                        "protection_level": "signature",
                        "group": "Acme",
                        "base_risk": "HIGH",
                        "technical_explanation": "Reads encrypted Acme vault entries.",
                        "misuse_scenarios": ["Token theft"],
                        "legitimate_use_cases": ["Acme companion sync"],
                        "android_version_notes": "Requires matching signing certificate.",
                        "references": ["https://example.invalid/docs"],
                    }
                ]
            ),
            encoding="utf-8",
        )
        db = PermissionDatabase()
        db.load_custom_file(custom_json)
        found = db.lookup("com.acme.permission.READ_VAULT")
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(found.base_risk, RiskLevel.HIGH)

    def test_single_dangerous_permission_not_classified_critical_or_malicious(self) -> None:
        manifest = self.tmp_dir / "AndroidManifest.xml"
        manifest.write_text(
            """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.cameraapp"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
    <uses-permission android:name="android.permission.CAMERA" />
    <application android:label="Simple Camera" android:allowBackup="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
""",
            encoding="utf-8",
        )
        report = analyze_inspection(inspect_target(manifest))
        self.assertEqual(report.overall_risk, RiskLevel.MEDIUM)
        self.assertEqual(report.unique_permissions_count, 1)
        self.assertTrue(any("does NOT prove" in note for note in report.analysis_scope_notes))

    def test_duplicates_unknown_custom_and_missing_permissions(self) -> None:
        # Missing permissions
        empty_manifest = self.tmp_dir / "AndroidManifest.xml"
        empty_manifest.write_text(
            "<manifest package='com.example.empty'><application/></manifest>",
            encoding="utf-8",
        )
        rep_empty = analyze_inspection(inspect_target(empty_manifest))
        self.assertEqual(rep_empty.unique_permissions_count, 0)
        self.assertEqual(rep_empty.overall_risk, RiskLevel.INFO)

        # Duplicates + unknown + custom declared
        complex_manifest = self.tmp_dir / "complex.xml"
        complex_manifest.write_text(
            """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.complex">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
    <permission android:name="com.example.complex.INTERNAL_IPC" />
    <uses-permission android:name="android.permission.READ_CONTACTS" />
    <uses-permission android:name="android.permission.READ_CONTACTS" />
    <uses-permission android:name="android.permission.UNKNOWN_OEM_CAP" />
    <uses-permission android:name="com.example.complex.INTERNAL_IPC" />
    <uses-permission android:name="com.vendor.sdk.CUSTOM_BIND" />
    <application android:label="Complex">
        <provider
            android:name=".OpenProvider"
            android:authorities="com.example.complex.open"
            android:exported="true" />
    </application>
</manifest>
""",
            encoding="utf-8",
        )
        rep = analyze_inspection(inspect_target(complex_manifest))
        self.assertEqual(rep.total_permission_declarations, 5)
        self.assertEqual(rep.unique_permissions_count, 4)
        self.assertEqual(rep.duplicate_permissions, ["android.permission.READ_CONTACTS"])
        self.assertIn("android.permission.UNKNOWN_OEM_CAP", rep.unknown_permissions)
        self.assertIn("com.example.complex.INTERNAL_IPC", rep.custom_permissions)
        self.assertIn("com.vendor.sdk.CUSTOM_BIND", rep.custom_permissions)
        rule_ids = {f.rule_id for f in rep.security_concerns}
        self.assertIn("RULE-PERM-DUP", rule_ids)
        self.assertIn("RULE-PERM-DECL", rule_ids)
        self.assertIn("RULE-COMP-002", rule_ids)

    def test_critical_rule_combination_accessibility_plus_overlay_and_legacy_sdk(self) -> None:
        manifest_bytes = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.highrisk">
    <uses-sdk android:minSdkVersion="19" android:targetSdkVersion="22" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" />
    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />
    <application android:label="HighRisk" android:debuggable="true">
        <service
            android:name=".MyAccService"
            android:exported="true"
            android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE">
            <intent-filter>
                <action android:name="android.accessibilityservice.AccessibilityService" />
            </intent-filter>
        </service>
    </application>
</manifest>
""".encode("utf-8")
        apk = write_test_apk(self.tmp_dir / "highrisk.apk", manifest_bytes)
        rep = analyze_inspection(inspect_target(apk))
        self.assertEqual(rep.overall_risk, RiskLevel.CRITICAL)
        rule_ids = {f.rule_id for f in rep.security_concerns}
        self.assertIn("RULE-SDK-001", rule_ids)
        self.assertIn("RULE-COMBO-001", rule_ids)
        self.assertIn("RULE-APP-001", rule_ids)


if __name__ == "__main__":
    unittest.main()
