import unittest
from importlib.metadata import PackageNotFoundError, version

from promptfence.secretshield_adapter import scan_with_secretshield
from promptfence.detector import scan_text, merge_findings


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
    def test_secretshield_backend_detects_a_fake_provider_token(self):
        fake_token = "ghp_abcdefghijklmnopqrstuvwxyz123456"
        findings = scan_with_secretshield(f"token = {fake_token}")

        self.assertTrue(any(item.rule_id == "secretshield.github_token" for item in findings))
        self.assertTrue(all(fake_token not in item.masked_preview for item in findings))

    def test_combined_findings_can_be_merged(self):
        source = "contact user@example.com and token=ghp_abcdefghijklmnopqrstuvwxyz123456"
        local = scan_text(source)
        external = scan_with_secretshield(source)
        combined = merge_findings(local + external)

        self.assertTrue(any(item.rule_id == "email_address" for item in combined))
        self.assertTrue(any(item.rule_id.startswith("secretshield.") for item in combined))


if __name__ == "__main__":
    unittest.main()
