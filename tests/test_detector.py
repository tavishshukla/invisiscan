import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from invisiscan.cli import main
from invisiscan.detector import scan_text
from invisiscan.redaction import redact_text
from invisiscan.report import build_sarif_report, format_json_report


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

    def test_environment_and_json_assignments(self):
        text = '{"OPENAI_API_KEY": "json-secret-value-123", "GITHUB_TOKEN": "github-token-value-123"}'
        findings = scan_text(text)
        self.assertEqual(sum(item.rule_id == "credential_assignment" for item in findings), 2)
        for finding in findings:
            self.assertNotIn(text[finding.start:finding.end], finding.masked_preview)

    def test_known_token_formats(self):
        samples = {
            "github_token": "ghp_abcdefghijklmnopqrstuvwxyz123456",
            "gitlab_token": "glpat-abcdefghijklmnopqrstuvwxyz1234",
            "aws_access_key": "AKIA1234567890ABCDEF",
            "openai_style_key": "sk-abcdefghijklmnopqrstuvwxyz123456",
            "bearer_token": "Bearer abcdefghijklmnopqrstuvwxyz123456",
            "slack_token": "xoxb-123456789012-123456789012",
            "stripe_secret_key": "sk_live_12345678901234567890",
            "google_api_key": "AIza012345678901234567890123456789012",
            "npm_token": "npm_123456789012345678901234567890123456",
        }
        for expected_rule, sample in samples.items():
            with self.subTest(rule=expected_rule):
                self.assertIn(expected_rule, self.finding_ids(sample))

    def test_private_key_block_redacts_body_not_only_header(self):
        text = (
            "-----BEGIN PRIVATE KEY-----\n"
            "SYNTHETIC-PRIVATE-KEY-MATERIAL-ONLY\n"
            "-----END PRIVATE KEY-----"
        )
        findings = scan_text(text)
        result = redact_text(text, findings)
        self.assertNotIn("SYNTHETIC-PRIVATE-KEY-MATERIAL-ONLY", result)
        self.assertIn("[REDACTED:CREDENTIAL]", result)

    def test_database_uri_captures_password(self):
        text = "DATABASE_URL=postgresql://demo:synthetic-db-password@db.example.test/app"
        findings = scan_text(text)
        finding = next(item for item in findings if item.rule_id == "database_connection_string")
        self.assertEqual(text[finding.start:finding.end], "synthetic-db-password")
        self.assertNotIn("synthetic-db-password", finding.masked_preview)

    def test_placeholder_assignments_are_ignored_narrowly(self):
        text = "API_KEY=YOUR_API_KEY\nPASSWORD=change_me\nTOKEN=actuallySecretValue123"
        ids = [item.rule_id for item in scan_text(text)]
        self.assertEqual(ids.count("credential_assignment"), 1)

    def test_ipv4_address_is_low_severity(self):
        findings = scan_text("Request came from 203.0.113.42")
        finding = next(item for item in findings if item.rule_id == "ipv4_address")
        self.assertEqual(finding.severity, "LOW")

    def test_unrelated_text_does_not_match(self):
        self.assertEqual(scan_text("The weather is nice today. Build completed."), [])

    def test_short_or_invalid_token_shapes_do_not_match(self):
        self.assertEqual(scan_text("ghp_short sk-not-a-real-key AKIA123"), [])

    def test_reports_confidence_and_fully_masks_personal_information(self):
        text = "postgres://user:syntheticvalue@host.example followed by user@private.example"
        findings = scan_text(text, source="sample.txt")
        self.assertEqual([item.rule_id for item in findings], [
            "database_connection_string", "email_address",
        ])
        email = findings[-1]
        self.assertEqual(email.confidence, "HIGH")
        self.assertEqual(email.end_column, len(text) + 1)
        self.assertNotIn("private.example", format_json_report(findings))
        sarif = build_sarif_report(findings)["runs"][0]["results"][-1]
        self.assertEqual(sarif["properties"]["confidence"], "HIGH")

    def test_line_column_and_source_metadata(self):
        text = "header\napi_key=topsecretvalue123\n"
        finding = scan_text(text, source="sample.env")[0]
        self.assertEqual(finding.source, "sample.env")
        self.assertEqual(finding.line, 2)
        self.assertEqual(finding.column, 9)
        self.assertEqual(finding.engine, "invisiscan")
        self.assertTrue(finding.remediation)

    def test_json_report_never_contains_raw_match(self):
        secret = "very_private_synthetic_value_123"
        report = format_json_report(scan_text(f"api_key={secret}"))
        self.assertNotIn(secret, report)
        self.assertIn("masked_preview", report)

    def test_sarif_has_schema_locations_and_no_raw_match(self):
        secret = "sarif_synthetic_secret_123456"
        finding = scan_text(f"password={secret}", source="settings.env")[0]
        report = build_sarif_report([finding])
        self.assertEqual(report["version"], "2.1.0")
        result = report["runs"][0]["results"][0]
        self.assertEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        self.assertNotIn(secret, json.dumps(report))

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

    def test_overlapping_findings_redact_union(self):
        text = "password=syntheticvalue123@example.com"
        findings = scan_text(text)
        self.assertEqual(len(findings), 1)
        self.assertNotIn("syntheticvalue123@example.com", redact_text(text, findings))

    def test_complete_credential_literal_redaction(self):
        cases = [
            ("password = \"FakePassword@123\"", "password = \"[REDACTED:CREDENTIAL]\""),
            ("secret_key = \"dummy_secret_key_123456789\"", "secret_key = \"[REDACTED:CREDENTIAL]\""),
            ("client_secret = 'sample with spaces !@#$%^&*()'", "client_secret = '[REDACTED:CREDENTIAL]'"),
            ("{\"secretKey\": \"fake!with/slash\", \"other\": 7}", "{\"secretKey\": \"[REDACTED:CREDENTIAL]\", \"other\": 7}"),
            ("password = \"abc\\\"def@123\"", "password = \"[REDACTED:CREDENTIAL]\""),
            ("password=FakePassword@123 # comment", "password=[REDACTED:CREDENTIAL] # comment"),
            ("PASSWORD=\"x\"", "PASSWORD=\"[REDACTED:CREDENTIAL]\""),
            ("API_KEY=\"YOUR_API_KEY\"\nsecret_key=\"[REDACTED]\"\nprint(\"ok\")", "API_KEY=\"YOUR_API_KEY\"\nsecret_key=\"[REDACTED]\"\nprint(\"ok\")"),
            ("password = os.getenv(\"PASSWORD\")", "password = os.getenv(\"PASSWORD\")"),
            ("password = process.env.PASSWORD", "password = process.env.PASSWORD"),
            ("password = \"pass with space\"", "password = \"[REDACTED:CREDENTIAL]\""),
            ("AWS_SECRET_ACCESS_KEY=\"fake!Cloud@Secret123\"", "AWS_SECRET_ACCESS_KEY=\"[REDACTED:CREDENTIAL]\""),
            ("signing_key = 'don\\'t-leak-this!'", "signing_key = '[REDACTED:CREDENTIAL]'"),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(redact_text(text, scan_text(text)), expected)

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

    def test_refuses_to_overwrite_existing_redacted_output_by_default(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "input.txt"
            destination = Path(folder) / "redacted.txt"
            source.write_text("password=verysecretvalue123", encoding="utf-8")
            destination.write_text("keep this", encoding="utf-8")
            result = main(["scan", str(source), "--redact-to", str(destination)])
            self.assertEqual(result, 2)
            self.assertEqual(destination.read_text(encoding="utf-8"), "keep this")

    def test_explicit_overwrite_creates_redacted_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "input.txt"
            destination = Path(folder) / "redacted.txt"
            original = "password=verysecretvalue123"
            source.write_text(original, encoding="utf-8")
            destination.write_text("old", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                result = main(["scan", str(source), "--redact-to", str(destination), "--overwrite"])
            self.assertEqual(result, 0)
            self.assertEqual(source.read_text(encoding="utf-8"), original)
            self.assertNotIn("verysecretvalue123", destination.read_text(encoding="utf-8"))

    def test_fail_on_findings_returns_one(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "input.txt"
            source.write_text("api_key=verysecretvalue123", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                result = main(["scan", str(source), "--fail-on-findings"])
            self.assertEqual(result, 1)


if __name__ == "__main__":
    unittest.main()
