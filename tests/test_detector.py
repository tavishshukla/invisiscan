import tempfile
import unittest
from pathlib import Path

from promptfence.cli import main
from promptfence.detector import scan_text
from promptfence.redaction import redact_text


class DetectorTests(unittest.TestCase):
    def finding_ids(self, text):
        return {finding.rule_id for finding in scan_text(text)}

    def test_detects_email_and_masks_local_part(self):
        findings = scan_text("Contact tavish@example.com for details.")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "email_address")
        self.assertNotEqual(findings[0].masked_preview, "tavish@example.com")
        self.assertNotIn("tavish", findings[0].masked_preview)

    def test_credential_assignment_masks_only_the_value(self):
        text = 'api_key = "supersecretvalue123"'
        findings = scan_text(text)
        finding = next(item for item in findings if item.rule_id == "credential_assignment")
        self.assertEqual(text[finding.start:finding.end], "supersecretvalue123")
        self.assertNotIn("api_key", finding.masked_preview)
        self.assertNotIn("supersecretvalue123", finding.masked_preview)

    def test_known_token_formats(self):
        samples = {
            "github_token": "ghp_abcdefghijklmnopqrstuvwxyz123456",
            "gitlab_token": "glpat-abcdefghijklmnopqrstuvwxyz1234",
            "aws_access_key": "AKIA1234567890ABCDEF",
            "openai_style_key": "sk-abcdefghijklmnopqrstuvwxyz123456",
            "bearer_token": "Bearer abcdefghijklmnopqrstuvwxyz123456",
        }
        for expected_rule, sample in samples.items():
            with self.subTest(rule=expected_rule):
                self.assertIn(expected_rule, self.finding_ids(sample))

    def test_private_key_header_is_detected(self):
        self.assertIn("private_key_header",
                      self.finding_ids("-----BEGIN PRIVATE KEY-----"))

    def test_indian_mobile_number_is_detected(self):
        self.assertIn("india_mobile", self.finding_ids("Call +91 9876543210"))

    def test_unrelated_text_does_not_match(self):
        self.assertEqual(scan_text("The weather is nice today. Build completed."), [])

    def test_short_or_invalid_token_shapes_do_not_match(self):
        self.assertEqual(scan_text("ghp_short sk-not-a-real-key AKIA123"), [])

    def test_redaction_preserves_surrounding_text(self):
        text = "hello tavish@example.com thanks"
        result = redact_text(text, scan_text(text))
        self.assertTrue(result.startswith("hello "))
        self.assertTrue(result.endswith(" thanks"))
        self.assertNotIn("tavish@example.com", result)
        self.assertIn("[REDACTED:", result)

    def test_redacts_multiple_matches_without_offset_drift(self):
        text = "api_key=aVeryLongSecret123 then password=bVeryLongSecret456"
        result = redact_text(text, scan_text(text))
        self.assertEqual(result.count("[REDACTED:CREDENTIAL]"), 2)
        self.assertNotIn("aVeryLongSecret123", result)
        self.assertNotIn("bVeryLongSecret456", result)

    def test_clean_text_has_no_findings(self):
        self.assertEqual(scan_text("No sensitive-looking values here."), [])


class CliSafetyTests(unittest.TestCase):
    def test_refuses_to_overwrite_input_file(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "input.txt"
            original = "api_key=verysecretvalue123"
            source.write_text(original, encoding="utf-8")
            result = main(["scan", str(source), "--redact-to", str(source)])
            self.assertEqual(result, 2)
            self.assertEqual(source.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
