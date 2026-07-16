# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "synthetic_case.json"


class PublicTriageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = Path(tempfile.mkdtemp(prefix=".test_tmp_", dir=ROOT))

    def tearDown(self) -> None:
        shutil.rmtree(self.temp, ignore_errors=True)

    def _relative(self, path: Path) -> str:
        return path.relative_to(ROOT).as_posix()

    def _run(self, input_path: Path, output_dir: Path, *extra: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [
                sys.executable,
                "triage.py",
                "--input",
                self._relative(input_path),
                "--output-dir",
                self._relative(output_dir),
                *extra,
            ],
            cwd=ROOT,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def _write_case(self, name: str, value: object) -> Path:
        path = self.temp / name
        path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        return path

    def test_valid_synthetic_is_deterministic_and_separates_claims(self) -> None:
        out_a = self.temp / "out-a"
        out_b = self.temp / "out-b"
        first = self._run(EXAMPLE, out_a)
        second = self._run(EXAMPLE, out_b)
        self.assertEqual(0, first.returncode, first.stderr)
        self.assertEqual(0, second.returncode, second.stderr)
        report_a = out_a / "SYNTH-AI-001_report.json"
        report_b = out_b / "SYNTH-AI-001_report.json"
        self.assertEqual(report_a.read_bytes(), report_b.read_bytes())
        report = json.loads(report_a.read_text(encoding="utf-8"))
        self.assertNotEqual(report["user_reported_facts"], report["source_claims"])
        self.assertGreaterEqual(len(report["risk_signals"]), 1)
        self.assertNotIn("某合成试点", first.stdout + first.stderr)

    def test_sensitive_scan_precedes_schema_validation_without_echo(self) -> None:
        secret = "not-a-real-test-value"
        case = {"worker_name": "测试姓名", "api_key": secret}
        result = self._run(self._write_case("sensitive.json", case), self.temp / "out")
        self.assertEqual(3, result.returncode)
        self.assertIn("sensitive_input_rejected", result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertFalse((self.temp / "out").exists())

    def test_missing_required_field_fails_without_output(self) -> None:
        case = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        del case["user_reported_facts"]
        result = self._run(self._write_case("missing.json", case), self.temp / "out")
        self.assertEqual(2, result.returncode)
        self.assertFalse((self.temp / "out").exists())

    def test_deidentified_requires_explicit_opt_in(self) -> None:
        case = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        case["case_id"] = "DEIDENTIFIED-001"
        case["data_classification"] = "deidentified"
        input_path = self._write_case("deidentified.json", case)
        denied = self._run(input_path, self.temp / "denied")
        allowed = self._run(input_path, self.temp / "allowed", "--allow-deidentified")
        self.assertEqual(2, denied.returncode)
        self.assertEqual(0, allowed.returncode, allowed.stderr)

    def test_absolute_paths_are_rejected_without_echo(self) -> None:
        result = subprocess.run(
            [sys.executable, "triage.py", "--input", str(EXAMPLE), "--output-dir", str(self.temp / "out")],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(2, result.returncode)
        self.assertNotIn(str(ROOT), result.stdout + result.stderr)

    def test_runtime_has_no_network_imports_or_application_logs(self) -> None:
        tree = ast.parse((ROOT / "triage.py").read_text(encoding="utf-8"))
        imported = {
            alias.name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        imported.update(
            node.module.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        )
        self.assertTrue({"socket", "requests", "urllib", "http", "ssl"}.isdisjoint(imported))
        result = self._run(EXAMPLE, self.temp / "out")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([], list(self.temp.rglob("*.log")))
        self.assertEqual([], list(self.temp.rglob("*.tmp")))

    def test_markdown_and_html_from_input_are_inert(self) -> None:
        case = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        case["case_id"] = "SYNTH-MARKUP-001"
        case["user_reported_facts"][0]["statement"] = (
            "合成描述 ![远程图](https://example.invalid/pixel.png) <script>test</script>"
        )
        result = self._run(self._write_case("markup.json", case), self.temp / "out")
        self.assertEqual(0, result.returncode, result.stderr)
        markdown = (self.temp / "out" / "SYNTH-MARKUP-001_report.md").read_text(encoding="utf-8")
        self.assertNotIn("![", markdown)
        self.assertNotIn("<script>", markdown)
        self.assertIn("&lt;script&gt;", markdown)


if __name__ == "__main__":
    unittest.main()
