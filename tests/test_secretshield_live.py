import unittest
from importlib.metadata import PackageNotFoundError, version

from promptfence.detector import merge_findings, scan_text
from promptfence.secretshield_adapter import scan_with_secretshield


try:
    version("secretshield")
    SECRET_SHIELD_INSTALLED = True
except PackageNotFoundError:
    SECRET_SHIELD_INSTALLED = False


@unittest.skipUnless(
    SECRET_SHIELD_INSTALLED,
    "install PromptFence with the [secretshield] extra to run live backend tests",
)
class SecretShieldLiveIntegrationTests(unittest.TestCase):
    def test_secretshield_entropy_heuristic_detects_a_random_fixture(self):
        random_fixture = "aX9pQ2zM7vL0rT4wK8yB1nD6fH3jC5sE"
        findings = scan_with_secretshield(random_fixture)

        self.assertTrue(any(item.rule_id == "secretshield.high_entropy" for item in findings))
        self.assertTrue(all(random_fixture not in item.masked_preview for item in findings))

    def test_combined_findings_can_be_merged(self):
        random_fixture = "aX9pQ2zM7vL0rT4wK8yB1nD6fH3jC5sE"
        source = f"contact user@example.com; opaque value: {random_fixture}"
        local = scan_text(source)
        external = scan_with_secretshield(source)
        combined = merge_findings(local + external)

        self.assertTrue(any(item.rule_id == "email_address" for item in combined))
        self.assertTrue(any(item.rule_id == "secretshield.high_entropy" for item in combined))


if __name__ == "__main__":
    unittest.main()
