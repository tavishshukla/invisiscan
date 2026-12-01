# Designing privacy-preserving reports for a secret scanner

*Engineering note · PromptFence*

A scanner can detect a credential correctly and still create a new disclosure by printing the complete match in its report.

That is why reporting needs its own security design. PromptFence treats a finding as a structured record that should be useful for triage without repeating the sensitive value it just identified.

## Keep the result useful without returning the secret

A PromptFence finding carries:

- A stable rule identifier and human-readable title.
- A category and severity.
- An explanation of why the pattern matters.
- The source path and line/column when available.
- A masked preview.
- The detector that produced the finding.
- A suggested remediation.

The report does not need the complete matched value to explain the problem. For overlapping detections, the report shows a generic overlapping-sensitive-text preview rather than attempting to reveal multiple partial values.

The source offset remains an internal character-offset span used by the redaction stage. It is not a byte offset into the original UTF-8 file.

## Why include the source location?

A list of findings without location information is difficult to use on a directory. Line and column metadata let a developer find the relevant region without copying the entire file into another tool.

The location is calculated against the original Python string. This matters for Unicode text: a character offset is not necessarily the same as a UTF-8 byte offset.

## Text, JSON, and SARIF are different interfaces

The human-readable report is designed for a person reviewing a prompt. JSON is intended for scripts and other tools. SARIF 2.1.0 adds a conventional rule/result model and source regions that can be consumed by compatible code-scanning systems.

The SARIF output is an export format, not an upload integration. PromptFence currently prints the report; it does not configure a GitHub Code Scanning workflow or upload results on the user's behalf.

Every output format must preserve the same core invariant: do not place the full raw match in normal reports.

## Redaction is a separate operation

Detection and reporting do not modify the input. Redaction is opt-in and writes a separate copy. Findings are merged where spans overlap and replacements are applied from right to left so the original offsets remain valid.

This is not an AST-aware transformation. Replacing a string value in JSON may leave the surrounding syntax valid, but the tool does not parse or validate JSON, YAML, source code, or SQL after redaction. Users must inspect the output.

## Failure must not look like a clean scan

Skipping an unreadable or oversized file is not the same as scanning it successfully and finding nothing. PromptFence reports scan issues and returns a distinct non-zero exit code for incomplete scans or engine failures.

That distinction is important for automation. A pipeline that interprets every empty findings list as a successful clean scan can hide failures in the scanner itself.

## Current limits

The report only describes the patterns that matched. It cannot establish that a credential is valid, active, or compromised, and it cannot prove that unrecognised sensitive information is absent. Source paths may themselves contain identifying information, so reports should still be handled thoughtfully.

The implementation is experimental. A passing test suite demonstrates the tested behavior, not complete detection coverage.

## Project

PromptFence is a local-first command-line scanner for text shared with AI tools.

- Source: https://github.com/tavishshukla/promptfence
- CLI and reporting reference: https://github.com/tavishshukla/promptfence/blob/main/docs/cli-reference.md
- Redaction semantics: https://github.com/tavishshukla/promptfence/blob/main/docs/redaction.md
- Threat model: https://github.com/tavishshukla/promptfence/blob/main/docs/threat-model.md
