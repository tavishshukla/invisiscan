# PromptFence

**A local-first, rule-based privacy scanner for text before it is shared with an AI service.**

PromptFence inspects text supplied by the user, identifies patterns that may represent credentials or personal information, and can write a separate redacted copy. It is designed as a transparent pre-sharing check, not as a network firewall or an automatic browser monitor.

> **Status: early prototype.** Findings are heuristic. A clean scan is not proof that content is safe.

## Problem and use case

Developers often paste source code, stack traces, configuration snippets, and logs into AI assistants to get help. Those materials can contain API keys, passwords, access tokens, email addresses, or phone numbers. The sensitive value may be unrelated to the question, but it can still be disclosed when the entire snippet is pasted.

A typical workflow:

1. A developer saves or copies a text snippet they intend to share.
2. PromptFence scans the local text before it leaves the machine.
3. The report identifies the matching rule, severity, explanation, and a masked preview.
4. The developer reviews the finding and optionally writes a redacted copy.
5. The developer inspects that copy before manually sharing it.

PromptFence does not decide whether a particular AI provider is trustworthy. It helps users catch common accidental disclosures before sharing.

## Current capabilities

- Local scanning of UTF-8 files and standard input.
- Rule-based detection using Python regular expressions.
- Initial rules for private-key headers, GitHub token patterns, AWS access-key IDs, AI-service-style keys, credential assignments, email addresses, and likely Indian mobile numbers.
- Findings include rule ID, category, severity, explanation, character offsets, and a masked preview.
- Overlapping detections are merged to avoid duplicate warnings over the same span.
- Optional redaction to a separate output file.
- Human-readable and JSON reports.
- Unit tests and a GitHub Actions test workflow.
- No third-party runtime dependencies and no network calls in the scanner.

## Architecture

```text
UTF-8 file / stdin
       |
       v
   CLI input
       |
       v
  Rule registry -----> regex rules + metadata
       |
       v
  Detection engine
       |
       +----> Finding records (offsets, category, severity, masked preview)
       |                              |
       v                              v
  Text / JSON report             Redaction engine
                                      |
                                      v
                              separate output file
```

The detector returns structured findings rather than printing directly. This keeps detection independent from the CLI and makes the engine easier to test or reuse in a future interface.

See [architecture](docs/architecture.md), [detection engine](docs/detection-engine.md), and [threat model](docs/threat-model.md).

## Install and run (Windows PowerShell)

Requires Python 3.10 or newer.

```powershell
py -m pip install -e .
py -m promptfence scan examples/sample_prompt.txt
```

Write a redacted copy:

```powershell
py -m promptfence scan examples/sample_prompt.txt --redact-to redacted.txt
```

Scan text from the clipboard through standard input:

```powershell
Get-Clipboard | py -m promptfence scan -
```

Get machine-readable JSON:

```powershell
py -m promptfence scan examples/sample_prompt.txt --json
```

Run tests:

```powershell
py -m unittest discover -s tests -v
```

## Example report

```text
PromptFence scan
Status: findings need review
Findings: 2

[HIGH] Possible AI-service API key
  Why: This resembles a known API-key format.
  Match: sk-••••••••••••••••••••••••

[MEDIUM] Email address
  Why: Email addresses can identify a person or an account.
  Match: t•••••@example.com
```

The displayed preview is masked. The report does not intentionally print the complete matched value.

## Security boundaries and limitations

- Regex matching can miss unknown formats and can flag harmless strings.
- The initial rule set is intentionally small; it is not a comprehensive DLP engine.
- A clean scan means only that no configured pattern matched.
- PromptFence does not intercept browser traffic, monitor applications, or automatically inspect clipboard changes.
- It does not upload content, call external reputation services, or submit prompts to AI providers.
- Redaction can alter meaning. Always inspect the generated copy before sharing.
- The original input remains unchanged; redaction writes to the path explicitly supplied by the user.

## Development status

This is a command-line proof of concept. The next engineering milestones are stronger rule tests and fixtures, configurable rules, more robust structured findings, and a review workflow that makes false positives easy to handle. A desktop interface is optional and comes after the detection engine is dependable.

## Project documents

- [Architecture](docs/architecture.md)
- [Detection engine](docs/detection-engine.md)
- [Threat model](docs/threat-model.md)
- [First technical article (draft)](articles/001-why-local-first-prompt-privacy.md)

## License

MIT. See [LICENSE](LICENSE).
