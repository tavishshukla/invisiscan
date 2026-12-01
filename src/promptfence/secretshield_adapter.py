"""Optional SecretShield backend, isolated in a child process.

SecretShield enables stdout/stderr/logging wrappers when imported. Running
its detector in a short-lived subprocess keeps those process-global hooks
out of the PromptFence process and keeps the dependency optional.
"""

from __future__ import annotations

import json
import subprocess
import sys

from .detector import Finding, merge_findings, scan_text


_SECRETShield_SCRIPT = r"""
import json
import sys

try:
    import secretshield
    # Its package import enables runtime stream/logging protection.
    # Disable that immediately: this process is being used only as a scanner.
    secretshield.disable()
    from secretshield.detector import detect
except ModuleNotFoundError:
    print(json.dumps({"error": "missing_dependency"}))
    raise SystemExit(3)

source = sys.stdin.read()
matches = detect(source)
print(json.dumps([
    {"start": match.start, "end": match.end, "kind": match.kind}
    for match in matches
]))
"""


class SecretShieldUnavailable(RuntimeError):
    """Raised when the optional SecretShield package is not installed."""


class SecretShieldBackendError(RuntimeError):
    """Raised when the isolated SecretShield scan cannot complete safely."""


_KIND_TITLES = {
    "aws_access_key_id": "AWS access-key identifier",
    "aws_secret_access_key": "AWS secret access key",
    "github_token": "GitHub token",
    "openai_api_key": "OpenAI API key",
    "anthropic_api_key": "Anthropic API key",
    "gitlab_token": "GitLab token",
    "slack_token": "Slack token",
    "stripe_key": "Stripe key",
    "google_api_key": "Google API key",
    "jwt": "JSON Web Token",
    "bearer_token": "Bearer token",
    "private_key_block": "Private-key block",
    "generic_labeled_secret": "Labeled credential",
    "high_entropy": "High-entropy string",
    "npm_token": "npm token",
    "pypi_token": "PyPI token",
    "sendgrid_api_key": "SendGrid API key",
    "huggingface_token": "Hugging Face token",
    "slack_webhook_url": "Slack webhook URL",
    "discord_webhook_url": "Discord webhook URL",
}


def decode_secretshield_matches(payload: str, source: str) -> list[Finding]:
    """Convert the child process's value-free JSON into PromptFence findings."""
    try:
        rows = json.loads(payload)
    except json.JSONDecodeError as error:
        raise SecretShieldBackendError("SecretShield returned invalid JSON.") from error

    if not isinstance(rows, list):
        raise SecretShieldBackendError("SecretShield returned an unexpected result.")

    findings: list[Finding] = []
    for row in rows:
        if not isinstance(row, dict):
            raise SecretShieldBackendError("SecretShield returned a malformed finding.")
        start, end, kind = row.get("start"), row.get("end"), row.get("kind")
        if (
            isinstance(start, bool) or not isinstance(start, int)
            or isinstance(end, bool) or not isinstance(end, int)
            or not isinstance(kind, str)
            or start < 0 or end <= start or end > len(source)
        ):
            raise SecretShieldBackendError("SecretShield returned invalid match offsets.")

        title = _KIND_TITLES.get(kind, kind.replace("_", " ").title())
        is_entropy = kind == "high_entropy"
        findings.append(Finding(
            rule_id=f"secretshield.{kind}",
            title=f"SecretShield: {title}",
            category="credential",
            severity="MEDIUM" if is_entropy else "HIGH",
            explanation=(
                "SecretShield's entropy heuristic flagged this value as potentially secret."
                if is_entropy else
                "SecretShield's detection rules recognised a known credential-like format."
            ),
            start=start,
            end=end,
            masked_preview="[SecretShield match redacted]",
        ))
    return findings


def scan_with_secretshield(source: str, timeout_seconds: int = 20) -> list[Finding]:
    """Run SecretShield's detector without importing it into this process."""
    try:
        result = subprocess.run(
            [sys.executable, "-c", _SECRETShield_SCRIPT],
            input=source,
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise SecretShieldBackendError(
            f"SecretShield scan exceeded {timeout_seconds} seconds."
        ) from error
    except OSError as error:
        raise SecretShieldBackendError("Could not start the SecretShield backend.") from error

    if result.returncode == 3:
        raise SecretShieldUnavailable(
            'SecretShield is not installed. Install PromptFence with: '
            'py -m pip install -e ".[secretshield]"'
        )
    if result.returncode != 0:
        # Do not echo child stderr: it may contain implementation details.
        raise SecretShieldBackendError(
            f"SecretShield backend exited with status {result.returncode}."
        )

    return decode_secretshield_matches(result.stdout, source)


def scan_combined(source: str) -> list[Finding]:
    """Run PromptFence and SecretShield, then merge overlapping spans."""
    combined = scan_text(source) + scan_with_secretshield(source)
    return merge_findings(combined)
