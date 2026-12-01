"""Redact detector findings from a copy of the original text."""

from __future__ import annotations

from .detector import Finding


def redact_text(text: str, findings: list[Finding]) -> str:
    """Replace matched spans right-to-left so earlier offsets remain valid."""
    output = text
    for finding in sorted(findings, key=lambda item: item.start, reverse=True):
        replacement = f"[REDACTED:{finding.category.upper().replace(' ', '_')}]"
        output = output[:finding.start] + replacement + output[finding.end:]
    return output
