import json
import subprocess
import unittest
from unittest.mock import patch

from promptfence.secretshield_adapter import (
    MAX_COMBINED_INPUT_BYTES,
    SecretShieldBackendError,
    decode_secretshield_matches,
    scan_with_secretshield,
)


class SecretShieldHardeningTests(unittest.TestCase):
    def test_rejects_unknown_finding_kind(self):
        with self.assertRaises(SecretShieldBackendError):
            decode_secretshield_matches(
                json.dumps([{"start": 0, "end": 6, "kind": "unexpected_kind"}]),
                "secret",
            )

    def test_rejects_extra_child_fields(self):
        with self.assertRaises(SecretShieldBackendError):
            decode_secretshield_matches(
                json.dumps([{"start": 0, "end": 6, "kind": "github_token", "value": "secret"}]),
                "secret",
            )

    def test_rejects_boolean_offsets(self):
        with self.assertRaises(SecretShieldBackendError):
            decode_secretshield_matches(
                json.dumps([{"start": True, "end": 6, "kind": "github_token"}]),
                "secret",
            )

    def test_rejects_oversized_input_before_starting_child(self):
        with patch("promptfence.secretshield_adapter.subprocess.run") as run:
            with self.assertRaises(SecretShieldBackendError):
                scan_with_secretshield("x" * (MAX_COMBINED_INPUT_BYTES + 1))
            run.assert_not_called()

    def test_rejects_invalid_timeout(self):
        with patch("promptfence.secretshield_adapter.subprocess.run") as run:
            with self.assertRaises(SecretShieldBackendError):
                scan_with_secretshield("small", timeout_seconds=0)
            run.assert_not_called()

    def test_invokes_child_without_a_shell(self):
        payload = json.dumps([{"start": 0, "end": 20, "kind": "github_token"}])
        completed = subprocess.CompletedProcess(args=["python"], returncode=0, stdout=payload, stderr="")
        with patch("promptfence.secretshield_adapter.subprocess.run", return_value=completed) as run:
            scan_with_secretshield("synthetic-token-value")
        args, kwargs = run.call_args
        self.assertIsInstance(args[0], list)
        self.assertNotIn("shell", kwargs)
        self.assertEqual(kwargs["timeout"], 20)
        self.assertEqual(kwargs["input"], "synthetic-token-value")

    def test_timeout_becomes_backend_error(self):
        with (
            patch(
                "promptfence.secretshield_adapter.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["python"], timeout=20),
            ),
            self.assertRaises(SecretShieldBackendError),
        ):
            scan_with_secretshield("synthetic")


if __name__ == "__main__":
    unittest.main()
