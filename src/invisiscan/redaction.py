"""Redact detector findings from a copy of the original text."""

from __future__ import annotations

import re

from .detector import Finding, merge_findings


def redact_text(text: str, findings: list[Finding]) -> str:
    """Validate, merge, and replace spans right-to-left on a new string."""
    validated: list[Finding] = []
    for finding in findings:
        if (
            isinstance(finding.start, bool) or not isinstance(finding.start, int)
            or isinstance(finding.end, bool) or not isinstance(finding.end, int)
            or finding.start < 0 or finding.end <= finding.start
            or finding.end > len(text)
            or not isinstance(finding.category, str)
        ):
            raise ValueError("finding contains invalid redaction offsets or metadata")
        validated.append(finding)

    output = text
    for finding in sorted(merge_findings(validated), key=lambda item: item.start, reverse=True):
        category = re.sub(r"[^A-Z0-9]+", "_", finding.category.upper()).strip("_") or "SENSITIVE"
        replacement = f"[REDACTED:{category}]"
        output = output[:finding.start] + replacement + output[finding.end:]
    return output
