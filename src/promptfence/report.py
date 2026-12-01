"""Human-readable and JSON report formatting."""

from __future__ import annotations

import json
from .detector import Finding


def build_report(findings: list[Finding]) -> dict[str, object]:
    counts = {
        severity: sum(1 for finding in findings if finding.severity == severity)
        for severity in ("HIGH", "MEDIUM", "LOW")
    }
    return {
        "product": "PromptFence",
        "status": "findings_need_review" if findings else "no_patterns_found",
        "summary": {"total_findings": len(findings), "by_severity": counts},
        "findings": [finding.to_dict() for finding in findings],
        "disclaimer": "Pattern matching is imperfect. No findings does not prove that text is safe to share.",
    }


def format_text_report(findings: list[Finding]) -> str:
    lines = [
        "PromptFence scan",
        "Status: findings need review" if findings else "Status: no known patterns found",
        f"Findings: {len(findings)}",
    ]
    for finding in findings:
        lines.extend(["", f"[{finding.severity}] {finding.title}",
                      f"  Why: {finding.explanation}", f"  Match: {finding.masked_preview}"])
    lines.extend(["", "Note: no findings does not prove that text is safe to share."])
    return "\n".join(lines)


def format_json_report(findings: list[Finding]) -> str:
    return json.dumps(build_report(findings), indent=2)
