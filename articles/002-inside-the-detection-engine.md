# Inside PromptFence: from regex match to redacted output

*Technical note · PromptFence 0.2 development*

PromptFence is deliberately split into small modules. The command-line interface handles files and terminal output, the detector creates structured findings, the report module serializes those findings, and the redaction module transforms a copy of the input.

## 1. Rules are data

Each detection rule has a stable identifier, title, category, severity, explanation, and compiled regular expression. A rule can optionally identify a named capture group containing the sensitive value. This matters for assignments such as `api_key = "…"`: the scanner should mask the value, not the harmless variable name.

## 2. Findings use character offsets

The detector records the start and end positions of the matched value in the original Python string. The report contains a masked preview rather than intentionally displaying the complete matched value.

## 3. Redaction runs from right to left

Replacing an early substring changes the positions of everything after it. PromptFence therefore applies replacements in descending offset order. Later replacements do not invalidate the offsets of earlier findings.

The CLI also refuses to write the redacted output to the same resolved path as the input file. This guards against an easy-to-make mistake that could destroy the original text.

## 4. Tests are part of the detection design

A rule should have positive examples that it is expected to catch and negative examples that it should ignore. Tests also check masking, offset handling, multiple redactions, and the input-overwrite guard.

A passing test suite does not establish that the scanner catches every real secret. It establishes only that the tested behavior matches the current specification.

## Current boundaries

PromptFence does not validate whether a credential is active, inspect browser traffic, monitor the clipboard automatically, or detect every kind of confidential information. Its rules are heuristics. A clean scan is not proof that a document is safe to share.

For implementation details, see [the detection-engine notes](../docs/detection-engine.md) and [the threat model](../docs/threat-model.md).
