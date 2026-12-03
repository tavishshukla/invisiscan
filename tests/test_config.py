import json
import tempfile
import unittest
from pathlib import Path

from invisiscan.config import ConfigurationError, load_config, validate_config
from invisiscan.detector import scan_text


class ConfigurationTests(unittest.TestCase):
    def test_default_configuration_is_empty_and_valid(self):
        self.assertEqual(
            validate_config({}),
            {
                "engine": None,
                "rules": {},
                "modules": {},
                "allowlist": {"exact_values": []},
                "custom_literals": [],
                "file_types": None,
            },
        )

    def test_detection_engine_can_be_selected(self):
        self.assertEqual(validate_config({"engine": "combined"})["engine"], "combined")

    def test_rejects_unknown_detection_engine(self):
        with self.assertRaises(ConfigurationError):
            validate_config({"engine": "remote"})

    def test_rule_disable_and_severity_override(self):
        text = "Contact user@example.test from 203.0.113.8"
        config = validate_config({
            "rules": {
                "email_address": {"enabled": False},
                "ipv4_address": {"severity": "MEDIUM"},
            }
        })
        findings = scan_text(text, config=config)
        self.assertEqual([item.rule_id for item in findings], ["ipv4_address"])
        self.assertEqual(findings[0].severity, "MEDIUM")

    def test_category_module_can_be_disabled(self):
        config = validate_config({"modules": {"personal information": False}})
        findings = scan_text("Contact user@example.test from 203.0.113.8", config=config)
        self.assertEqual([item.rule_id for item in findings], ["ipv4_address"])
        with self.assertRaises(ConfigurationError):
            validate_config({"modules": {"credential": "off"}})

    def test_exact_allowlist_only_suppresses_exact_value(self):
        config = validate_config({"allowlist": {"exact_values": ["known-safe-demo-value"]}})
        text = "api_key=known-safe-demo-value\npassword=another-demo-secret"
        findings = scan_text(text, config=config)
        self.assertEqual(len(findings), 1)
        self.assertEqual(text[findings[0].start:findings[0].end], "another-demo-secret")

    def test_custom_literal_rule(self):
        config = validate_config({
            "custom_literals": [{
                "id": "custom_internal_marker",
                "title": "Internal marker",
                "category": "internal data",
                "severity": "MEDIUM",
                "explanation": "This literal is defined by the local project configuration.",
                "value": "INTERNAL-ONLY-MARKER",
            }]
        })
        finding = scan_text("read INTERNAL-ONLY-MARKER before sharing", config=config)[0]
        self.assertEqual(finding.rule_id, "custom_internal_marker")
        self.assertNotIn("INTERNAL-ONLY-MARKER", finding.masked_preview)

    def test_custom_file_types_are_normalized(self):
        config = validate_config({"file_types": [".TXT", ".env", "Dockerfile"]})
        self.assertEqual(config["file_types"], [".txt", ".env", "dockerfile"])

    def test_rejects_invalid_file_type_glob(self):
        with self.assertRaises(ConfigurationError):
            validate_config({"file_types": ["*.py"]})

    def test_rejects_unknown_rule_id(self):
        with self.assertRaises(ConfigurationError):
            validate_config({"rules": {"not_a_real_rule": {"enabled": False}}})

    def test_rejects_invalid_severity(self):
        with self.assertRaises(ConfigurationError):
            validate_config({"rules": {"email_address": {"severity": "CRITICAL"}}})

    def test_rejects_regex_custom_rule_field(self):
        with self.assertRaises(ConfigurationError):
            validate_config({
                "custom_literals": [{
                    "id": "custom_bad_rule",
                    "title": "Bad",
                    "category": "test",
                    "severity": "LOW",
                    "explanation": "No arbitrary regular expressions are accepted.",
                    "value": "safe",
                    "pattern": "(.+)+",
                }]
            })

    def test_rejects_duplicate_custom_ids(self):
        item = {
            "id": "custom_demo",
            "title": "Demo",
            "category": "test",
            "severity": "LOW",
            "explanation": "A test literal.",
            "value": "demo-value",
        }
        with self.assertRaises(ConfigurationError):
            validate_config({"custom_literals": [item, item]})

    def test_loads_utf8_json_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "invisiscan.json"
            path.write_text(json.dumps({"rules": {"email_address": {"enabled": False}}}), encoding="utf-8")
            loaded = load_config(path)
        self.assertFalse(loaded["rules"]["email_address"]["enabled"])

    def test_rejects_invalid_json_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "invisiscan.json"
            path.write_text("{invalid", encoding="utf-8")
            with self.assertRaises(ConfigurationError):
                load_config(path)


if __name__ == "__main__":
    unittest.main()
