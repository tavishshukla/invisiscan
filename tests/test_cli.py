import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from promptfence.cli import main


class CliTests(unittest.TestCase):
    def test_stdin_scan_produces_json(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch("sys.stdin", io.StringIO("api_key=synthetic-stdin-secret")):
            result = main(["scan", "-", "--json"])
        self.assertEqual(result, 0)
        self.assertIn('"status": "findings_need_review"', output.getvalue())
        self.assertNotIn("synthetic-stdin-secret", output.getvalue())

    def test_directory_scan_reports_file_locations(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "app.py").write_text("PASSWORD=synthetic-file-secret", encoding="utf-8")
            nested = root / "src"
            nested.mkdir()
            (nested / "settings.env").write_text("TOKEN=another-synthetic-secret", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = main(["scan", str(root), "--recursive", "--json"])
        self.assertEqual(result, 0)
        self.assertIn("src/settings.env", output.getvalue())
        self.assertIn('"files_scanned": 2', output.getvalue())
        self.assertNotIn("synthetic-file-secret", output.getvalue())

    def test_incomplete_directory_scan_has_explicit_status(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "good.txt").write_text("ordinary text", encoding="utf-8")
            (root / "bad.txt").write_bytes(b"\xff\xfe")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = main(["scan", str(root), "--json"])
        report = json.loads(output.getvalue())
        self.assertEqual(result, 2)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["scan"]["files_scanned"], 1)

    def test_json_stdout_remains_valid_when_redacting(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "input.txt"
            destination = Path(folder) / "redacted.txt"
            source.write_text("api_key=synthetic-json-secret", encoding="utf-8")
            output = io.StringIO()
            errors = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                result = main(["scan", str(source), "--json", "--redact-to", str(destination)])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "findings_need_review")
        self.assertIn("Redacted copy written", errors.getvalue())

    def test_sarif_output_mode(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "app.env"
            source.write_text("API_KEY=synthetic-sarif-value", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = main(["scan", str(source), "--sarif"])
        self.assertEqual(result, 0)
        self.assertIn('"version": "2.1.0"', output.getvalue())
        self.assertNotIn("synthetic-sarif-value", output.getvalue())

    def test_scan_git_command_scans_staged_index_content(self):
        if not shutil.which("git"):
            self.skipTest("Git is required for staged-scan CLI tests")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "-C", folder, "init", "--quiet"], check=True)
            subprocess.run(["git", "-C", folder, "config", "user.name", "PromptFence Tests"], check=True)
            subprocess.run(["git", "-C", folder, "config", "user.email", "promptfence-tests@example.invalid"], check=True)
            source = root / ".env"
            source.write_text("API_KEY=synthetic-staged-secret123\\n", encoding="utf-8")
            subprocess.run(["git", "-C", folder, "add", ".env"], check=True)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = main(["scan-git", folder, "--json"])
        report = json.loads(output.getvalue())
        self.assertEqual(result, 0)
        self.assertEqual(report["scan"]["files_scanned"], 1)
        self.assertIn("credential_assignment", [item["rule_id"] for item in report["findings"]])
        self.assertNotIn("synthetic-staged-secret123", output.getvalue())

    def test_rejects_redaction_for_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            output = io.StringIO()
            with contextlib.redirect_stderr(output):
                result = main(["scan", folder, "--redact-to", str(Path(folder) / "out.txt")])
        self.assertEqual(result, 2)
        self.assertIn("single file or stdin", output.getvalue())


if __name__ == "__main__":
    unittest.main()
