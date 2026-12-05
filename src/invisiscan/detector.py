"""Local, deterministic detection for potentially sensitive text."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass, replace

from .registry import RULE_MODULES, RULES, Rule

__all__ = ["RULES", "Finding", "Rule", "locate_findings", "merge_findings", "scan_text"]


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
    engine: str = "invisiscan"
    remediation: str = "Review the value and replace it with a safe placeholder before sharing."
    confidence: str = "MEDIUM"
    end_line: int | None = None
    end_column: int | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


_PLACEHOLDERS = {
    "your_api_key", "your_api_token", "your_token", "your_password",
    "your_secret", "change_me", "changeme", "replace_me", "insert_here",
    "placeholder", "example_value", "dummy_value", "redacted", "null",
    "none", "undefined", "[redacted]", "[redacted:credential]",
}
_SEVERITY_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _is_placeholder(value: str) -> bool:
    normalized = value.strip().strip("\"'").lower()
    if normalized in _PLACEHOLDERS:
        return True
    if normalized.startswith("$") and normalized.endswith("}") and len(normalized) <= 128:
        return True
    return len(normalized) >= 6 and set(normalized) <= {"*", "x", "•", "-", "_"}


_URI_AUTHORITY = re.compile(r"""(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://[^/\s"'<>?#]+""")


def locate_findings(text: str, findings: list[Finding]) -> list[Finding]:
    if not findings:
        return findings
    offsets = {offset for item in findings for offset in (item.start, item.end)}
    positions = {}
    breaks = re.finditer(r"\r\n|\r|\n", text)
    boundary = next(breaks, None)
    line, line_start = 1, 0
    for offset in sorted(offsets):
        while boundary is not None and boundary.end() <= offset:
            line += 1
            line_start = boundary.end()
            boundary = next(breaks, None)
        positions[offset] = (line, offset - line_start + 1)
    located = []
    for item in findings:
        line, column = positions[item.start]
        end_line, end_column = positions[item.end]
        located.append(replace(item, line=line, column=column, end_line=end_line, end_column=end_column))
    return located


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
        last = item if item.end > previous.end else previous
        merged[-1] = replace(
            chosen, start=previous.start, end=max(previous.end, item.end),
            masked_preview="[overlapping sensitive text]",
            source=previous.source or item.source, line=previous.line,
            column=previous.column, engine=engine, end_line=last.end_line, end_column=last.end_column,
        )
    return merged


def _scan_rules(
    text: str, rules: tuple[Rule, ...], overrides: dict, allowlist: set[str], source: str | None,
) -> Iterable[Finding]:
    for rule in rules:
        override = overrides.get(rule.rule_id, {})
        if isinstance(override, dict) and override.get("enabled") is False:
            continue
        severity = override.get("severity", rule.severity) if isinstance(override, dict) else rule.severity
        authorities = (
            _URI_AUTHORITY.finditer(text)
            if rule.rule_id == "email_address" and "://" in text else iter(())
        )
        authority = next(authorities, None)
        for match in rule.pattern.finditer(text):
            groups = rule.secret_group if isinstance(rule.secret_group, list) else [rule.secret_group]
            group = next((group for group in groups if match.start(group) >= 0), None)
            if group is None:
                continue
            start, end = match.span(group)
            value = match.group(group)
            while authority is not None and authority.end() <= start:
                authority = next(authorities, None)
            if authority is not None and authority.start() <= start and end <= authority.end():
                continue
            if value in allowlist:
                continue
            if rule.rule_id in {"credential_assignment", "cloud_secret_assignment", "database_connection_string"} and _is_placeholder(value):
                continue
            yield Finding(
                rule_id=rule.rule_id, title=rule.title, category=rule.category,
                severity=severity, explanation=rule.explanation, start=start, end=end,
                masked_preview="[redacted]", source=source, engine="invisiscan",
                remediation=rule.remediation, confidence=rule.confidence,
            )

def module_enabled(config: dict[str, object] | None, category: str) -> bool:
    modules = (config or {}).get("modules")
    return not isinstance(modules, dict) or modules.get(category) is not False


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
    for category, rules in RULE_MODULES.items():
        if module_enabled(settings, category):
            findings.extend(_scan_rules(text, rules, enabled_rules, exact_allowlist, source))

    custom_literals = settings.get("custom_literals", [])
    if isinstance(custom_literals, list):
        for custom in custom_literals:
            if not isinstance(custom, dict):
                continue
            if not module_enabled(settings, custom["category"]):
                continue
            value = custom.get("value")
            if not isinstance(value, str) or not value or value in exact_allowlist:
                continue
            cursor = 0
            while True:
                start = text.find(value, cursor)
                if start < 0:
                    break
                end = start + len(value)
                findings.append(Finding(
                    rule_id=custom["id"], title=custom["title"],
                    category=custom["category"], severity=custom["severity"],
                    explanation=custom["explanation"], start=start, end=end,
                    masked_preview="[redacted]", confidence="HIGH", source=source,
                    engine="invisiscan-custom",
                    remediation=custom.get("remediation", "Remove this value or replace it with a safe example."),
                ))
                cursor = end

    return locate_findings(text, merge_findings(findings))
