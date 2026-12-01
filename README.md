# PromptFence

**A local-first, rule-based privacy scanner for text before it is shared with an AI service.**

PromptFence inspects text supplied by the user, identifies patterns that may represent credentials or personal information, and can write a separate redacted copy. It is a transparent pre-sharing check, not a network firewall or automatic browser monitor.

> **Status: early prototype.** Findings are heuristic. A clean scan is not proof that content is safe.

## Problem and use case

Developers often paste source code, stack traces, configuration snippets, and logs into AI assistants to get help. Those materials can contain API keys, passwords, access tokens, email addresses, or phone numbers. The sensitive value may be unrelated to the question, but it can still be disclosed when the entire snippet is pasted.

A typical workflow:

1. Save or copy a text snippet you intend to share.
2. Scan it locally with PromptFence.
3. Review the rule, severity, explanation, and masked preview.
4. Optionally create a redacted copy.
5. Inspect that copy before manually sharing it.

PromptFence does not decide whether an AI provider is trustworthy. It helps catch common accidental disclosures before sharing.

## Current capabilities

- Local scanning of UTF-8 files and standard input.
- Pattern rules for private-key headers, GitHub and GitLab token shapes, AWS access-key IDs, AI-service-style keys, bearer tokens, credential assignments, email addresses, and likely Indian mobile numbers.
- Structured findings with rule IDs, categories, severity, explanations, character offsets, and masked previews.
- Overlap merging and right-to-left redaction.
- Protection against accidentally overwriting the input file with redacted output.
- Human-readable and JSON reports.
- Unit tests and a GitHub Actions workflow.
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
       +----> Finding records
       |          |
       v          v
  Text / JSON   Redaction engine
  report             |
                     v
              separate output file
```

The detector returns structured findings rather than printing directly. This keeps detection independent from the CLI and makes the engine easier to test or reuse.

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

Scan clipboard text through standard input:

```powershell
Get-Clipboard | py -m promptfence scan -
```

Get JSON output:

```powershell
py -m promptfence scan examples/sample_prompt.txt --json
```

Run tests:

```powershell
py -m unittest discover -s tests -v
```

## Security boundaries

- Regex matching can miss unknown formats and can flag harmless strings.
- A clean scan means only that no configured pattern matched.
- PromptFence does not intercept browser traffic, monitor applications, or automatically inspect clipboard changes.
- It does not upload content, call external reputation services, or submit prompts to AI providers.
- Redaction can alter meaning. Always inspect the generated copy before sharing.
- The original input remains unchanged; the CLI rejects using the same resolved path for input and redacted output.

## Project documents

- [Architecture](docs/architecture.md)
- [Detection engine](docs/detection-engine.md)
- [Threat model](docs/threat-model.md)
- [Integration proposal](docs/integration-proposal.md) — proposed shared-core approach; no external project has been merged.
- [Article 1: Why local-first prompt privacy?](articles/001-why-local-first-prompt-privacy.md)
- [Article 2: Inside PromptFence](articles/002-inside-the-detection-engine.md)
- [Article 3: Two places secrets leak](articles/003-two-boundaries-one-privacy-toolkit.md)
- [External publication pack](publishing/external-publication-pack.md) — platform-specific titles, tags, and submission notes.
- [Project announcement](docs/launch-announcement.md)

## License

MIT. See [LICENSE](LICENSE).
