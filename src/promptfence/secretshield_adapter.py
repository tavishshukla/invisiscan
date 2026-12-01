"""Optional SecretShield backend, isolated in a child process."""

from __future__ import annotations

import json
import subprocess
import sys

from .detector import Finding, merge_findings, scan_text


MAX_COMBINED_INPUT_BYTES = 5 * 1024 * 1024
MAX_CHILD_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_CHILD_FINDINGS = 10_000

_SECRETShield_SCRIPT = r"""
import json
import sys

try:
    import secretshield
    # Package import enables runtime stream/logging protection.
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


def _line_column(source: str, offset: int) -> tuple[int, int]:
    line = source.count("\n", 0, offset) + 1
    previous_newline = source.rfind("\n", 0, offset)
    return line, offset - previous_newline


def decode_secretshield_matches(payload: str, source: str) -> list[Finding]:
    """Validate value-free child JSON and convert it into normalized findings."""
    if len(payload.encode("utf-8")) > MAX_CHILD_OUTPUT_BYTES:
        raise SecretShieldBackendError("SecretShield returned too much output.")
    try:
        rows = json.loads(payload)
    except (json.JSONDecodeError, UnicodeError) as error:
        raise SecretShieldBackendError("SecretShield returned invalid JSON.") from error

    if not isinstance(rows, list) or len(rows) > MAX_CHILD_FINDINGS:
        raise SecretShieldBackendError("SecretShield returned an unexpected result.")

    findings: list[Finding] = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"start", "end", "kind"}:
            raise SecretShieldBackendError("SecretShield returned a malformed finding.")
        start, end, kind = row["start"], row["end"], row["kind"]
        if (
            isinstance(start, bool) or not isinstance(start, int)
            or isinstance(end, bool) or not isinstance(end, int)
            or not isinstance(kind, str) or kind not in _KIND_TITLES
            or start < 0 or end <= start or end > len(source)
        ):
            raise SecretShieldBackendError("SecretShield returned invalid match metadata.")

        line, column = _line_column(source, start)
        is_entropy = kind == "high_entropy"
        findings.append(Finding(
            rule_id=f"secretshield.{kind}",
            title=f"SecretShield: {_KIND_TITLES[kind]}",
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
            source=None,
            line=line,
            column=column,
            engine="secretshield",
            remediation="Review the credential, remove it from shared text, and rotate it if it may have been exposed.",
        ))
    return findings


def scan_with_secretshield(source: str, timeout_seconds: int = 20) -> list[Finding]:
    """Run SecretShield's detector without importing it into this process."""
    if len(source.encode("utf-8")) > MAX_COMBINED_INPUT_BYTES:
        raise SecretShieldBackendError("Combined-engine input exceeds the 5 MiB limit.")
    if not 1 <= timeout_seconds <= 120:
        raise SecretShieldBackendError("SecretShield timeout must be between 1 and 120 seconds.")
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
        raise SecretShieldBackendError(
            f"SecretShield backend exited with status {result.returncode}."
        )
    return decode_secretshield_matches(result.stdout, source)


def scan_combined(
    source: str,
    config: dict[str, object] | None = None,
    source_path: str | None = None,
) -> list[Finding]:
    """Run both detectors and merge their overlapping findings."""
    built_in = scan_text(source, config=config, source=source_path)
    try:
        extra = scan_with_secretshield(source)
    except (SecretShieldUnavailable, SecretShieldBackendError):
        raise
    if source_path:
        extra = [
            Finding(
                rule_id=item.rule_id, title=item.title, category=item.category,
                severity=item.severity, explanation=item.explanation,
                start=item.start, end=item.end, masked_preview=item.masked_preview,
                source=source_path, line=item.line, column=item.column,
                engine=item.engine, remediation=item.remediation,
            )
            for item in extra
        ]
    return merge_findings(built_in + extra)
