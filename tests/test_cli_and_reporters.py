"""Integration tests for CLI commands, exit codes, JSON, and HTML output."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from apk_perm_audit import __version__
from apk_perm_audit.cli import main
from apk_perm_audit.errors import ExitCode
from tests.axml_builder import build_axml_manifest, TYPE_INT_DEC, TYPE_STRING, write_test_apk


class TestCliAndReporters(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

        axml = build_axml_manifest(
            [
                (
                    "manifest",
                    {
                        "package": (TYPE_STRING, "com.example.clitest"),
                        "android:versionCode": (TYPE_INT_DEC, 3),
                        "android:versionName": (TYPE_STRING, "1.2.3"),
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
                            {"android:name": (TYPE_STRING, "android.permission.ACCESS_FINE_LOCATION")},
                            [],
                        ),
                        (
                            "uses-permission",
                            {"android:name": (TYPE_STRING, "android.permission.INTERNET")},
                            [],
                        ),
                        (
                            "application",
                            {"android:label": (TYPE_STRING, "<script>alert('xss')</script>App")},
                            [],
                        ),
                    ],
                )
            ],
            utf8=True,
        )
        self.apk_path = write_test_apk(self.tmp_dir / "sample.apk", axml)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_scan_terminal_json_html_and_xss_escaping(self) -> None:
        # Terminal
        code, out, _ = self._run_cli(["scan", str(self.apk_path), "--no-color", "--quiet"])
        self.assertEqual(code, ExitCode.SUCCESS)
        self.assertIn("com.example.clitest", out)
        self.assertIn("ACCESS_FINE_LOCATION", out)
        self.assertIn("RECOMMENDED INVESTIGATION STEPS", out)

        # JSON
        code, json_out, _ = self._run_cli(["scan", str(self.apk_path), "--format", "json", "--quiet"])
        self.assertEqual(code, ExitCode.SUCCESS)
        data = json.loads(json_out)
        self.assertEqual(data["package_name"], "com.example.clitest")
        self.assertEqual(data["sdk_info"]["min_sdk"], 24)
        self.assertEqual(data["sdk_info"]["target_sdk"], 34)
        self.assertEqual(data["unique_permissions_count"], 2)

        # HTML (must escape <script> tag from untrusted manifest!)
        html_file = self.tmp_dir / "out" / "report.html"
        code, _, _ = self._run_cli(
            ["scan", str(self.apk_path), "--format", "html", "--output", str(html_file), "--quiet"]
        )
        self.assertEqual(code, ExitCode.SUCCESS)
        html_content = html_file.read_text(encoding="utf-8")
        self.assertNotIn("<script>alert('xss')</script>", html_content)
        self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", html_content)

    def test_cli_fail_on_threshold_exit_code(self) -> None:
        # sample.apk has ACCESS_FINE_LOCATION -> MEDIUM
        code, _, _ = self._run_cli(
            ["scan", str(self.apk_path), "--fail-on", "MEDIUM", "--quiet"]
        )
        self.assertEqual(code, ExitCode.RISK_THRESHOLD_EXCEEDED)

        code_ok, _, _ = self._run_cli(
            ["scan", str(self.apk_path), "--fail-on", "HIGH", "--quiet"]
        )
        self.assertEqual(code_ok, ExitCode.SUCCESS)

    def test_cli_recursive_batch_scan_with_partial_failure(self) -> None:
        batch_dir = self.tmp_dir / "apks"
        nested = batch_dir / "sub"
        nested.mkdir(parents=True)
        (batch_dir / "valid.apk").write_bytes(self.apk_path.read_bytes())
        (nested / "bad.apk").write_bytes(b"corrupt")

        code, out, _ = self._run_cli(
            ["scan", str(batch_dir), "--recursive", "--format", "json", "--quiet"]
        )
        self.assertEqual(code, ExitCode.PARTIAL_BATCH_FAILURE)
        payload = json.loads(out)
        self.assertEqual(payload["batch_summary"]["succeeded"], 1)
        self.assertEqual(payload["batch_summary"]["failed"], 1)

    def test_cli_permissions_list_and_info(self) -> None:
        code, out, _ = self._run_cli(["permissions", "--list"])
        self.assertEqual(code, ExitCode.SUCCESS)
        self.assertIn("READ_SMS", out)
        self.assertIn("BIND_ACCESSIBILITY_SERVICE", out)

        code2, out2, _ = self._run_cli(["permissions", "--info", "READ_SMS", "--format", "json"])
        self.assertEqual(code2, ExitCode.SUCCESS)
        info = json.loads(out2)
        self.assertEqual(info["identifier"], "android.permission.READ_SMS")

        code3, out3, _ = self._run_cli(["permissions", "--list", "--group", "SMS"])
        self.assertEqual(code3, ExitCode.SUCCESS)
        self.assertIn("READ_SMS", out3)
        self.assertNotIn("CAMERA", out3)

    def test_cli_config_toml_and_invalid_input_exit_codes(self) -> None:
        cfg_file = self.tmp_dir / "audit.toml"
        cfg_file.write_text(
            '[apk_perm_audit]\nmax_apk_bytes = 10\n',
            encoding="utf-8",
        )
        code, _, err = self._run_cli(
            ["scan", str(self.apk_path), "--config", str(cfg_file), "--quiet"]
        )
        self.assertEqual(code, ExitCode.SECURITY_LIMIT_OR_PARSE_ERROR)
        self.assertIn("max_apk_bytes", err)

        code_missing, _, _ = self._run_cli(
            ["scan", str(self.tmp_dir / "nonexistent.apk"), "--quiet"]
        )
        self.assertEqual(code_missing, ExitCode.USAGE_OR_INPUT_ERROR)

    def test_subprocess_module_version(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        proc = subprocess.run(
            [sys.executable, "-m", "apk_perm_audit", "--version"],
            cwd=str(repo_root),
            env={"PYTHONPATH": str(repo_root / "src")},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn(__version__, proc.stdout)


if __name__ == "__main__":
    unittest.main()
