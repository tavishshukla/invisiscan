import unittest

from promptfence.detector import scan_text
from promptfence.redaction import redact_text


class DetectorTests(unittest.TestCase):
    def test_detects_email_without_exposing_full_value(self):
        findings = scan_text("Contact tavish@example.com for details.")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "email_address")
        self.assertNotEqual(findings[0].masked_preview, "tavish@example.com")

    def test_detects_credential_assignment(self):
        findings = scan_text("api_key = 'supersecretvalue123'")
        self.assertTrue(any(item.severity == "HIGH" for item in findings))

    def test_detects_github_token_pattern(self):
        findings = scan_text("token: ghp_abcdefghijklmnopqrstuvwxyz123456")
        self.assertTrue(any(item.rule_id == "github_token" for item in findings))

    def test_redaction_preserves_surrounding_text(self):
        text = "hello tavish@example.com thanks"
        result = redact_text(text, scan_text(text))
        self.assertTrue(result.startswith("hello "))
        self.assertTrue(result.endswith(" thanks"))
        self.assertNotIn("tavish@example.com", result)
        self.assertIn("[REDACTED:", result)

    def test_clean_text_has_no_findings(self):
        self.assertEqual(scan_text("The weather is nice today."), [])


if __name__ == "__main__":
    unittest.main()
