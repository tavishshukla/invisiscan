"""Local, deterministic detection for potentially sensitive text."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    category: str
    severity: str
    explanation: str
    pattern: re.Pattern[str]
    secret_group: str | int = 0
    remediation: str = "Review the value and replace it with a safe placeholder before sharing."


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    category: str
    severity: str
    explanation: str
    start: int
    end: int
    masked_preview: str
    source: str | None = None
    line: int | None = None
    column: int | None = None
    engine: str = "promptfence"
    remediation: str = "Review the value and replace it with a safe placeholder before sharing."

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


RULES: tuple[Rule, ...] = (
    Rule("private_key_block", "Private-key block", "credential", "HIGH",
         "This resembles a complete PEM private-key block.",
         re.compile(r"(?P<secret>-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{0,65536}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)")),
    Rule("private_key_header", "Private-key header", "credential", "HIGH",
         "This resembles the beginning of a PEM private-key block.",
         re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    Rule("github_token", "Possible GitHub token", "credential", "HIGH",
         "This resembles a GitHub access-token format.",
         re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    Rule("gitlab_token", "Possible GitLab token", "credential", "HIGH",
         "This resembles a GitLab personal access-token format.",
         re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    Rule("aws_access_key", "Possible AWS access-key ID", "credential", "HIGH",
         "This resembles an AWS access-key identifier.",
         re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule("openai_style_key", "Possible AI-service API key", "credential", "HIGH",
         "This resembles an API-key format used by an AI service.",
         re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    Rule("google_api_key", "Possible Google API key", "credential", "HIGH",
         "This resembles a Google API-key format.",
         re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    Rule("slack_token", "Possible Slack token", "credential", "HIGH",
         "This resembles a Slack access-token format.",
         re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    Rule("stripe_secret_key", "Possible Stripe secret key", "credential", "HIGH",
         "This resembles a Stripe secret or restricted-key format.",
         re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    Rule("npm_token", "Possible npm token", "credential", "HIGH",
         "This resembles an npm access-token format.",
         re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    Rule("jwt", "Possible JSON Web Token", "credential", "HIGH",
         "This resembles a three-part JSON Web Token; its signature and validity are not checked.",
         re.compile(r"\b(?P<secret>eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,})\b"),
         secret_group="secret"),
    Rule("bearer_token", "Possible bearer token", "credential", "HIGH",
         "Bearer tokens grant access to whoever possesses them.",
         re.compile(r"(?i)\bBearer\s+(?P<secret>[A-Za-z0-9._~+/=-]{12,})"),
         secret_group="secret"),
    Rule("database_connection_string", "Database connection password", "credential", "HIGH",
         "This resembles a database connection URI containing a password.",
         re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis)://[^:\s/@]+:(?P<secret>[^@\s/:]{6,})@"),
         secret_group="secret"),
    Rule("cloud_secret_assignment", "Cloud secret assignment", "credential", "HIGH",
         "This looks like a cloud-provider secret access key assignment.",
         re.compile(r"""(?i)\b(?:[A-Za-z0-9_]*aws_secret_access_key|[A-Za-z0-9_]*azure_client_secret|[A-Za-z0-9_]*client_secret)\b\s*[:=]\s*["']?(?P<secret>[A-Za-z0-9_./+=-]{8,})["']?"""),
         secret_group="secret"),
    Rule("credential_assignment", "Credential-like assignment", "credential", "HIGH",
         "This looks like a value assigned to a password, token, secret, or API-key field.",
         re.compile(r"""(?i)\b(?:[A-Za-z_][A-Za-z0-9_]*_)?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|secret|password|passwd|pwd|private[_-]?key)\b["']?\s*[:=]\s*["']?(?P<secret>[A-Za-z0-9_./+=-]{8,})["']?"""),
         secret_group="secret"),
    Rule("email_address", "Email address", "personal information", "MEDIUM",
         "Email addresses can identify a person or an account.",
         re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
         remediation="Remove the address or replace it with a fictional example address."),
    Rule("india_mobile", "Possible Indian mobile number", "personal information", "MEDIUM",
         "This resembles a 10-digit Indian mobile number, optionally with +91.",
         re.compile(r"(?<!\w)(?:\+91[\s-]?)?[6-9]\d{9}(?!\w)"),
         remediation="Remove the number or replace it with a clearly fictional example."),
    Rule("ipv4_address", "IPv4 address", "network identifier", "LOW",
         "An IP address can identify a device or network in logs and diagnostics.",
         re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])"),
         remediation="Check whether the address is sensitive in context; replace it with a documentation-only address if needed."),
)


_PLACEHOLDERS = {
    "your_api_key", "your_api_token", "your_token", "your_password",
    "your_secret", "change_me", "changeme", "replace_me", "insert_here",
    "placeholder", "example_value", "dummy_value", "redacted", "null",
    "none", "undefined",
}
_SEVERITY_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _masked(value: str) -> str:
    if len(value) <= 4:
        return "•" * len(value)
    if "@" in value:
        local, domain = value.split("@", 1)
        return f"{local[:1]}{'•' * max(2, len(local) - 1)}@{domain}"
    return value[:3] + "•" * min(24, max(4, len(value) - 3))


def _is_placeholder(value: str) -> bool:
    normalized = value.strip().strip("\"'").lower()
    if normalized in _PLACEHOLDERS:
        return True
    if normalized.startswith("$") and normalized.endswith("}") and len(normalized) <= 128:
        return True
    return len(normalized) >= 6 and set(normalized) <= {"*", "x", "•", "-", "_"}


def _line_column(offset: int, line_starts: list[int]) -> tuple[int, int]:
    index = bisect_right(line_starts, offset) - 1
    return index + 1, offset - line_starts[index] + 1


def _is_email_in_url_authority(text: str, start: int, end: int) -> bool:
    """Avoid treating the user-info/host portion of a connection URI as an email."""
    scheme_start = text.rfind("://", 0, start)
    if scheme_start < 0:
        return False
    authority_end = text.find("/", scheme_start + 3)
    if authority_end < 0:
        authority_end = len(text)
    return start < authority_end and end <= authority_end and "@" in text[start:end]


def merge_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Merge overlapping spans without exposing the underlying matched text."""
    ordered = sorted(findings, key=lambda item: (item.start, -(item.end - item.start)))
    merged: list[Finding] = []
    for item in ordered:
        if not merged or item.start >= merged[-1].end:
            merged.append(item)
            continue
        previous = merged[-1]
        chosen = item if _SEVERITY_RANK.get(item.severity, 0) > _SEVERITY_RANK.get(previous.severity, 0) else previous
        engine = previous.engine if previous.engine == item.engine else "combined"
        merged[-1] = Finding(
            rule_id=chosen.rule_id, title=chosen.title, category=chosen.category,
            severity=chosen.severity, explanation=chosen.explanation,
            start=previous.start, end=max(previous.end, item.end),
            masked_preview="[overlapping sensitive text]",
            source=previous.source or item.source, line=previous.line,
            column=previous.column, engine=engine, remediation=chosen.remediation,
        )
    return merged


def scan_text(
    text: str,
    config: dict[str, object] | None = None,
    source: str | None = None,
) -> list[Finding]:
    """Find likely sensitive strings. Raw matches are never placed in findings."""
    settings = config or {}
    rule_settings = settings.get("rules", {})
    allowlist_settings = settings.get("allowlist", {})
    enabled_rules = rule_settings if isinstance(rule_settings, dict) else {}
    allowlist = allowlist_settings if isinstance(allowlist_settings, dict) else {}
    allow_values = allowlist.get("exact_values", [])
    exact_allowlist = set(allow_values) if isinstance(allow_values, list) else set()

    findings: list[Finding] = []
    for rule in RULES:
        override = enabled_rules.get(rule.rule_id, {})
        if isinstance(override, dict) and override.get("enabled") is False:
            continue
        severity = override.get("severity", rule.severity) if isinstance(override, dict) else rule.severity
        for match in rule.pattern.finditer(text):
            start, end = match.span(rule.secret_group)
            value = match.group(rule.secret_group)
            if rule.rule_id == "email_address" and _is_email_in_url_authority(text, start, end):
                continue
            if value in exact_allowlist:
                continue
            if rule.rule_id in {"credential_assignment", "cloud_secret_assignment", "database_connection_string"} and _is_placeholder(value):
                continue
            findings.append(Finding(
                rule_id=rule.rule_id, title=rule.title, category=rule.category,
                severity=severity, explanation=rule.explanation, start=start, end=end,
                masked_preview=_masked(value), source=source, engine="promptfence",
                remediation=rule.remediation,
            ))

    custom_literals = settings.get("custom_literals", [])
    if isinstance(custom_literals, list):
        for custom in custom_literals:
            if not isinstance(custom, dict):
                continue
            value = custom["value"]
            cursor = 0
            while True:
                start = text.find(value, cursor)
                if start < 0:
                    break
                end = start + len(value)
                if value not in exact_allowlist:
                    findings.append(Finding(
                        rule_id=custom["id"], title=custom["title"],
                        category=custom["category"], severity=custom["severity"],
                        explanation=custom["explanation"], start=start, end=end,
                        masked_preview=_masked(value), source=source,
                        engine="promptfence-custom",
                        remediation=custom.get("remediation", "Remove this value or replace it with a safe example."),
                    ))
                cursor = end

    findings = merge_findings(findings)
    line_starts = [0]
    line_starts.extend(index + 1 for index, char in enumerate(text) if char == "\n")
    located: list[Finding] = []
    for item in findings:
        line, column = _line_column(item.start, line_starts)
        located.append(Finding(
            rule_id=item.rule_id, title=item.title, category=item.category,
            severity=item.severity, explanation=item.explanation,
            start=item.start, end=item.end, masked_preview=item.masked_preview,
            source=item.source, line=line, column=column, engine=item.engine,
            remediation=item.remediation,
        ))
    return located
