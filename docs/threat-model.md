# Threat model and safety boundaries

## Security objective

Reduce accidental disclosure of recognisable credentials and some personal identifiers when a user manually prepares text for an external AI service.

## Assets

- API keys, access tokens, passwords, database credentials, and private-key material.
- Personal identifiers such as email addresses and phone numbers.
- Network identifiers present in logs.
- The original input and any redacted copy.

## Trust boundaries

The scanner operates locally. The CLI reads selected UTF-8 files or standard input. The extension reads open editor text and can scan a user's workspace files on request. It does not transmit scanned content, call remote classification services, or use telemetry. Combined mode starts a local child Python process for the optional SecretShield detector.

The child process is not a sandbox. It runs with the same operating-system permissions as the InvisiScan process.

## In scope

- Recognising a limited set of common credential and personal-information formats.
- Showing masked previews, explanations, source locations, and remediation guidance.
- Writing a separate redacted copy when explicitly requested.
- Bounded file/directory scanning and a value-free child-process response format.

## Out of scope

- Network interception, browser extensions, or automatic clipboard monitoring.
- Detecting every kind of personal or confidential information.
- Verifying whether a credential is valid, active, or compromised.
- Judging the privacy policy or security of an AI provider.
- Protecting data after a user shares it.
- Parsing and validating all programming-language or structured-document formats.

## Threats and mitigations

| Threat | Mitigation | Remaining risk |
| --- | --- | --- |
| Recognisable token is pasted into a prompt | Fixed patterns and optional SecretShield detector | Unknown formats and unusual encodings may pass |
| Report displays a complete matched value | Reports use masked previews and do not serialize raw matches | Future output paths must preserve this invariant |
| Redaction shifts offsets | Findings are merged and replacements run right-to-left | Syntax may be altered; structured output is not parsed |
| Source file is overwritten | Separate output, exclusive create by default, explicit overwrite option | User can intentionally replace an unrelated destination |
| Directory contains a symlink or binary file | Symlinks are skipped; binary markers and UTF-8 decoding are checked | File-system changes can still occur during scanning |
| Large input consumes excessive resources | Per-file limits, a CLI directory-entry limit, and an extension worker timeout | Skipped or failed inputs may need separate review |
| Optional package changes process-global streams | SecretShield runs in a child interpreter | The child is not sandboxed and shares user permissions |
| User mistakes a clean result for proof | Reports carry an explicit disclaimer and errors use non-zero exit codes | User may still over-trust a heuristic result |

## Safe-use statement

InvisiScan is a review aid, not a data-loss-prevention guarantee. A clean result means only that the selected rules did not match. Review findings and redacted files manually, use least-privilege credentials, and rotate a credential if it may already have been exposed.
