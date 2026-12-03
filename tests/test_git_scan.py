import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from invisiscan.config import validate_config
from invisiscan.git_scan import scan_staged_changes


@unittest.skipUnless(shutil.which("git"), "Git is required for staged-scan tests")
class GitStagedScanTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self._git("init", "--quiet")
        self._git("config", "user.name", "InvisiScan Tests")
        self._git("config", "user.email", "invisiscan-tests@example.invalid")

    def tearDown(self):
        self.temporary.cleanup()

    def _git(self, *arguments):
        return subprocess.run(
            ["git", "-C", str(self.root), *arguments],
            capture_output=True,
            check=True,
        )

    def test_scans_staged_index_content_not_unstaged_worktree_content(self):
        source = self.root / ".env"
        source.write_text("API_KEY=stagedsecretvalue123\n", encoding="utf-8")
        self._git("add", ".env")
        source.write_text("API_KEY=workingtreeplaceholder\n", encoding="utf-8")

        result = scan_staged_changes(self.root)

        self.assertEqual(result.files_scanned, 1)
        self.assertTrue(any(item.rule_id == "credential_assignment" for item in result.findings))
        self.assertEqual(result.findings[0].source, ".env")
        self.assertNotIn("stagedsecretvalue123", result.findings[0].masked_preview)

    def test_staged_scan_uses_configured_file_types(self):
        source = self.root / "sample.custom"
        source.write_text("API_KEY=stagedsecretvalue123", encoding="utf-8")
        self._git("add", source.name)
        config = validate_config({"file_types": [".custom"]})

        result = scan_staged_changes(self.root, config=config)

        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.findings[0].rule_id, "credential_assignment")

    def test_unstaged_only_changes_are_not_scanned(self):
        source = self.root / ".env"
        source.write_text("safe=value\n", encoding="utf-8")
        self._git("add", ".env")
        self._git("commit", "--quiet", "-m", "add safe file")
        source.write_text("API_KEY=unstagedsecretvalue123\n", encoding="utf-8")

        result = scan_staged_changes(self.root)

        self.assertEqual(result.files_scanned, 0)
        self.assertFalse(result.findings)
        self.assertTrue(any("no added or modified staged files" in issue.reason for issue in result.issues))

    def test_skips_binary_staged_files_and_reports_incomplete_scan(self):
        source = self.root / "binary.txt"
        source.write_bytes(b"hello\x00world")
        self._git("add", "binary.txt")

        result = scan_staged_changes(self.root)

        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(result.files_skipped, 1)
        self.assertTrue(result.issues)

    def test_skips_oversized_staged_files(self):
        source = self.root / "large.txt"
        source.write_text("A" * 100, encoding="utf-8")
        self._git("add", "large.txt")

        result = scan_staged_changes(self.root, max_file_bytes=32)

        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(result.files_skipped, 1)
        self.assertIn("limit", result.issues[0].reason)

    def test_rejects_non_repository_path(self):
        with tempfile.TemporaryDirectory() as outside:
            result = scan_staged_changes(outside)

        self.assertEqual(result.files_scanned, 0)
        self.assertTrue(result.issues)
        self.assertIn("not inside a Git repository", result.issues[0].reason)


if __name__ == "__main__":
    unittest.main()
