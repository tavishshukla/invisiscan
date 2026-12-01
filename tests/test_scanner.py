import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from promptfence.config import validate_config
from promptfence.scanner import scan_path


class ScannerTests(unittest.TestCase):
    def test_scans_single_text_file(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "sample.env"
            source.write_text("API_KEY=verysecretvalue123", encoding="utf-8")
            result = scan_path(source)
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.findings[0].rule_id, "credential_assignment")

    def test_scans_supported_directory_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "app.py").write_text("API_KEY=verysecretvalue123", encoding="utf-8")
            (root / "notes.txt").write_text("Contact person@example.test", encoding="utf-8")
            (root / "ignored.bin").write_bytes(b"\x00\x01\x02")
            result = scan_path(root)
        self.assertEqual(result.files_scanned, 2)
        self.assertEqual(result.files_skipped, 1)
        self.assertEqual(len(result.findings), 2)

    def test_recursive_scan_and_default_directory_exclusions(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            nested = root / "src"
            nested.mkdir()
            ignored = root / ".venv"
            ignored.mkdir()
            (nested / "settings.env").write_text("TOKEN=verysecretvalue123", encoding="utf-8")
            (ignored / "settings.env").write_text("TOKEN=anothersecretvalue123", encoding="utf-8")
            result = scan_path(root, recursive=True)
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.findings[0].source, "src/settings.env")

    def test_exclusion_glob(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "keep.env").write_text("PASSWORD=verysecretvalue123", encoding="utf-8")
            (root / "skip.log").write_text("PASSWORD=othersecretvalue123", encoding="utf-8")
            result = scan_path(root, excludes=("skip.log",))
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.files_skipped, 1)

    def test_custom_file_types_replace_default_directory_extensions(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "code.py").write_text("PASSWORD=verysecretvalue123", encoding="utf-8")
            (root / "config.custom").write_text("TOKEN=anothersecretvalue123", encoding="utf-8")
            config = validate_config({"file_types": [".custom"]})
            result = scan_path(root, config=config)
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.findings[0].source, "config.custom")

    def test_directory_entry_limit_marks_partial_scan_incomplete(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("a.txt", "b.txt", "c.txt"):
                (root / name).write_text("safe text", encoding="utf-8")
            with patch("promptfence.scanner.MAX_DIRECTORY_ENTRIES", 2):
                result = scan_path(root)
        self.assertEqual(result.files_scanned, 2)
        self.assertTrue(any("entry limit" in issue.reason for issue in result.issues))

    def test_skips_binary_and_invalid_utf8_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "binary.txt").write_bytes(b"hello\x00world")
            (root / "encoding.txt").write_bytes(b"\xff\xfe\xfa")
            result = scan_path(root)
        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(result.files_skipped, 2)
        self.assertEqual(len(result.issues), 2)

    def test_skips_oversized_file(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "large.txt"
            source.write_text("A" * 100, encoding="utf-8")
            result = scan_path(source, max_file_bytes=32)
        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(result.files_skipped, 1)
        self.assertIn("limit", result.issues[0].reason)

    def test_rejects_symlink_source_when_supported(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "real.txt"
            link = root / "link.txt"
            source.write_text("safe text", encoding="utf-8")
            try:
                link.symlink_to(source)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not available in this environment")
            result = scan_path(link)
        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(result.files_skipped, 1)

    def test_empty_directory_is_not_reported_as_clean(self):
        with tempfile.TemporaryDirectory() as folder:
            result = scan_path(Path(folder))
        self.assertEqual(result.files_scanned, 0)
        self.assertTrue(result.issues)


if __name__ == "__main__":
    unittest.main()
