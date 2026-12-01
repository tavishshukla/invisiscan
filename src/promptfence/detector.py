"""Local pattern-based detection for potentially sensitive text."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Iterable


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    category: str
    severity: str
    explanation: str
    pattern: re.Pattern[str]
    secret_group: str | int = 0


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

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


RULES: tuple[Rule, ...] = (
    Rule("private_key_header", "Private-key block", "credential", "HIGH",
         "This looks like the beginning of a private cryptographic key.",
         re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    Rule("github_token", "Possible GitHub token", "credential", "HIGH",
         "This resembles a GitHub access-token format.",
         re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    Rule("gitlab_token", "Possible GitLab token", "credential", "HIGH",
         "This resembles a GitLab personal access-token format.",
         re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    Rule("aws_access_key", "Possible AWS access-key ID", "credential", "HIGH",
         "This resembles an AWS access-key identifier.",
         re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    Rule("openai_style_key", "Possible AI-service API key", "credential", "HIGH",
         "This resembles an API-key format used by an AI service.",
         re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    Rule("bearer_token", "Possible bearer token", "credential", "HIGH",
         "Bearer tokens grant access to whoever possesses them.",
         re.compile(r"(?i)\bBearer\s+(?P<secret>[A-Za-z0-9._~+/=-]{12,})"),
         secret_group="secret"),
    Rule("credential_assignment", "Credential-like assignment", "credential", "HIGH",
         "This looks like a value assigned to a password, token, secret, or API-key field.",
         re.compile(r"""(?i)\b(?:api[_-]?key|access[_-]?token|secret|password|passwd|client[_-]?secret)\b\s*[:=]\s*["']?(?P<secret>[A-Za-z0-9_./+=-]{8,})["']?"""),
         secret_group="secret"),
    Rule("email_address", "Email address", "personal information", "MEDIUM",
         "Email addresses can identify a person or an account.",
         re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)),
    Rule("india_mobile", "Possible Indian mobile number", "personal information", "MEDIUM",
         "This resembles a 10-digit Indian mobile number, optionally with +91.",
         re.compile(r"(?<!\w)(?:\+91[\s-]?)?[6-9]\d{9}(?!\w)")),
)


def _masked(value: str) -> str:
    if len(value) <= 4:
        return "•" * len(value)
    if "@" in value:
        local, domain = value.split("@", 1)
        return f"{local[:1]}{'•' * max(2, len(local) - 1)}@{domain}"
    return value[:3] + "•" * min(24, max(4, len(value) - 3))


def merge_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Merge overlapping findings into deterministic, non-duplicated spans."""
    ordered = sorted(findings, key=lambda item: (item.start, -(item.end - item.start)))
    merged: list[Finding] = []
    rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
    for item in ordered:
        if not merged or item.start >= merged[-1].end:
            merged.append(item)
            continue
        previous = merged[-1]
        chosen = item if rank[item.severity] > rank[previous.severity] else previous
        merged[-1] = Finding(
            rule_id=chosen.rule_id, title=chosen.title, category=chosen.category,
            severity=chosen.severity, explanation=chosen.explanation,
            start=min(previous.start, item.start), end=max(previous.end, item.end),
            masked_preview="[overlapping sensitive text]",
        )
    return merged


def scan_text(text: str) -> list[Finding]:
    """Find likely sensitive strings without returning their raw contents."""
    findings: list[Finding] = []
    for rule in RULES:
        for match in rule.pattern.finditer(text):
            start, end = match.span(rule.secret_group)
            findings.append(Finding(
                rule_id=rule.rule_id, title=rule.title, category=rule.category,
                severity=rule.severity, explanation=rule.explanation,
                start=start, end=end,
                masked_preview=_masked(match.group(rule.secret_group)),
            ))
    return merge_findings(findings)
