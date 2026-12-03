"""Human-readable, JSON, and SARIF report formatting."""

from __future__ import annotations

import json

from . import __version__
from .detector import Finding


def build_report(
    findings: list[Finding],
    summary: dict[str, object] | None = None,
) -> dict[str, object]:
    counts = {
        severity: sum(1 for finding in findings if finding.severity == severity)
        for severity in ("HIGH", "MEDIUM", "LOW")
    }
    incomplete = bool(summary and summary.get("issues"))
    status = (
        "incomplete" if incomplete else
        "findings_need_review" if findings else
        "no_patterns_found"
    )
    result: dict[str, object] = {
        "product": "InvisiScan",
        "version": __version__,
        "status": status,
        "summary": {"total_findings": len(findings), "by_severity": counts},
        "findings": [finding.to_dict() for finding in findings],
        "disclaimer": "Pattern matching is imperfect. No findings does not prove that text is safe to share.",
    }
    if summary:
        result["scan"] = summary
    return result


def format_text_report(
    findings: list[Finding],
    summary: dict[str, object] | None = None,
) -> str:
    incomplete = bool(summary and summary.get("issues"))
    status_line = (
        "Status: scan incomplete; some input could not be checked" if incomplete else
        "Status: findings need review" if findings else
        "Status: no known patterns found"
    )
    lines = [
        "InvisiScan scan",
        status_line,
        f"Findings: {len(findings)}",
    ]
    if summary:
        lines.append(
            f"Files scanned: {summary.get('files_scanned', 0)} | "
            f"skipped: {summary.get('files_skipped', 0)}"
        )
    for finding in findings:
        location = ""
        if finding.source:
            location = f"  Location: {finding.source}"
            if finding.line is not None:
                location += f":{finding.line}:{finding.column or 1}"
        lines.extend([
            "",
            f"[{finding.severity}] {finding.title} ({finding.rule_id})",
            f"  Confidence: {finding.confidence}",
            f"  Why: {finding.explanation}",
            f"  Match: {finding.masked_preview}",
            f"  Engine: {finding.engine}",
            f"  Fix: {finding.remediation}",
        ])
        if location:
            lines.append(location)
    if summary and summary.get("issues"):
        lines.extend(["", "Files not scanned:"])
        for issue in summary["issues"]:
            lines.append(f"  - {issue.get('path', '(unknown)')}: {issue.get('reason', 'not scanned')}")
    lines.extend(["", "Note: no findings does not prove that text is safe to share."])
    return "\n".join(lines)


def format_json_report(
    findings: list[Finding],
    summary: dict[str, object] | None = None,
) -> str:
    return json.dumps(build_report(findings, summary), indent=2, ensure_ascii=False)


def build_sarif_report(findings: list[Finding]) -> dict[str, object]:
    """Build a SARIF 2.1.0 document without including raw matched values."""
    unique_rules: dict[str, Finding] = {}
    for finding in findings:
        unique_rules.setdefault(finding.rule_id, finding)
    rule_ids = sorted(unique_rules)
    rule_indexes = {rule_id: index for index, rule_id in enumerate(rule_ids)}
    rules = []
    for rule_id in rule_ids:
        finding = unique_rules[rule_id]
        rules.append({
            "id": rule_id,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.explanation},
            "help": {"text": finding.remediation},
            "properties": {"category": finding.category, "defaultSeverity": finding.severity},
        })

    results = []
    for finding in findings:
        level = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}.get(finding.severity, "warning")
        result: dict[str, object] = {
            "ruleId": finding.rule_id,
            "ruleIndex": rule_indexes[finding.rule_id],
            "level": level,
            "message": {"text": finding.explanation},
            "properties": {
                "category": finding.category,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "engine": finding.engine,
                "maskedPreview": finding.masked_preview,
                "remediation": finding.remediation,
            },
        }
        if finding.source:
            physical: dict[str, object] = {"artifactLocation": {"uri": finding.source.replace("\\", "/")}}
            if finding.line is not None:
                region = {"startLine": finding.line, "startColumn": finding.column or 1}
                if finding.end_line is not None and finding.end_column is not None:
                    region.update(endLine=finding.end_line, endColumn=finding.end_column)
                physical["region"] = region
            result["locations"] = [{"physicalLocation": physical}]
        results.append(result)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "InvisiScan", "version": __version__, "rules": rules}},
            "results": results,
        }],
    }


def format_sarif_report(findings: list[Finding]) -> str:
    return json.dumps(build_sarif_report(findings), indent=2, ensure_ascii=False)
