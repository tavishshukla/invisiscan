import json
import unittest

from promptfence.secretshield_adapter import (
    SecretShieldBackendError,
    decode_secretshield_matches,
)


class SecretShieldAdapterTests(unittest.TestCase):
    def test_decodes_value_free_finding(self):
        source = "Authorization: Bearer fake-token-value-123456"
        start = source.index("fake-token")
        end = len(source)
        payload = json.dumps([{
            "start": start,
            "end": end,
            "kind": "bearer_token",
        }])

        findings = decode_secretshield_matches(payload, source)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "secretshield.bearer_token")
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertNotIn("fake-token-value-123456", findings[0].masked_preview)
        self.assertNotIn("fake-token-value-123456", findings[0].explanation)

    def test_high_entropy_is_medium_severity(self):
        source = "aX9pQ2zM7vL0rT4wK8yB1nD6fH3jC5sE"
        payload = json.dumps([{
            "start": 0,
            "end": len(source),
            "kind": "high_entropy",
        }])

        finding = decode_secretshield_matches(payload, source)[0]

        self.assertEqual(finding.severity, "MEDIUM")
        self.assertIn("entropy", finding.explanation)

    def test_rejects_out_of_range_offsets(self):
        with self.assertRaises(SecretShieldBackendError):
            decode_secretshield_matches(
                json.dumps([{"start": 0, "end": 999, "kind": "github_token"}]),
                "short",
            )

    def test_rejects_malformed_json(self):
        with self.assertRaises(SecretShieldBackendError):
            decode_secretshield_matches("not-json", "source")

    def test_rejects_non_list_payload(self):
        with self.assertRaises(SecretShieldBackendError):
            decode_secretshield_matches(json.dumps({"unexpected": True}), "source")


if __name__ == "__main__":
    unittest.main()
