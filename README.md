# InvisiScan

**A local-first privacy scanner for text before it is shared with AI tools.**

InvisiScan inspects text supplied by the user, identifies patterns that may represent credentials or personal information, and can write a separate redacted copy. It is a transparent pre-sharing check, not a network firewall or automatic browser monitor.

> **Status: early prototype.** Findings are heuristic. A clean scan is not proof that content is safe.

## Problem and use case

Developers often paste source code, stack traces, configuration snippets, and logs into AI assistants to get help. Those materials can contain API keys, passwords, access tokens, email addresses, or phone numbers. The sensitive value may be unrelated to the question, but it can still be disclosed when the entire snippet is pasted.

A typical workflow:

1. Save or copy a text snippet you intend to share.
2. Scan it locally with InvisiScan.
3. Review the rule, severity, explanation, and masked preview.
4. Optionally create a redacted copy.
5. Inspect that copy before manually sharing it.

InvisiScan does not decide whether an AI provider is trustworthy. It helps catch common accidental disclosures before sharing.

## Detection engines

InvisiScan has two selectable modes:

- **InvisiScan engine (default):** the built-in rules detect common credential formats, email addresses, and likely Indian mobile numbers. It has no third-party runtime dependencies.
- **Combined engine (optional):** runs the built-in InvisiScan rules plus the detection engine from [SecretShield](https://github.com/Sam3360/secretshield), which adds broader provider-specific patterns and a high-entropy heuristic.

The SecretShield integration is an optional adapter, not a fork or a merge into Samarth Chugh's repository. SecretShield is installed from its published Python package under its MIT license. Its detector runs in a short-lived child process because importing SecretShield automatically installs stdout/stderr/logging protection in the importing process. Process isolation prevents those global hooks from changing InvisiScan's own terminal or logging behavior.

The child process receives the text through standard input and returns only match offsets and rule kinds. Raw matched values are not included in its JSON response. The actual redacted output is still created by InvisiScan.

Install the optional backend:

```powershell
py -m pip install -e ".[secretshield]"
```

Run the combined scan:

```powershell
py -m invisiscan scan examples/sample_prompt.txt --engine combined
py -m invisiscan scan examples/sample_prompt.txt --engine combined --redact-to redacted.txt
```

The default remains InvisiScan-only:

```powershell
py -m invisiscan scan examples/sample_prompt.txt
```

SecretShield project: [github.com/Sam3360/secretshield](https://github.com/Sam3360/secretshield). This integration uses its detector as an optional backend; it does not import its runtime protection into the InvisiScan process or claim that the two projects have been officially merged.

## Current capabilities

- Local scanning of UTF-8 files, directories, standard input, and staged Git index contents.
- Read-only staged-change scanning that inspects the exact staged blob rather than potentially different working-tree contents.
- Pattern rules for private-key headers, GitHub and GitLab token shapes, AWS access-key IDs, AI-service-style keys, bearer tokens, credential assignments, email addresses, and likely Indian mobile numbers.
- Optional combined detection using SecretShield's known-format and entropy-based rules.
- Structured findings with rule IDs, categories, severity, explanations, character offsets, and masked previews.
- Overlap merging and right-to-left redaction.
- Protection against accidentally overwriting the input file with redacted output.
- Human-readable and JSON reports.
- Unit tests and a GitHub Actions workflow.
- No network calls when scanning. In combined mode, the optional detector runs locally in a child process.

## Architecture

```text
UTF-8 file / stdin
       |
       v
   InvisiScan CLI
       |
       +----------------------+
       |                      |
       v                      v
 InvisiScan rules      optional SecretShield
       |                isolated child process
       |                      |
       +----------+-----------+
                  |
                  v
          structured findings
                  |
          overlap resolution
                  |
           redaction engine
                  |
          separate output file
```

The detector returns structured findings rather than printing directly. The CLI and redaction engine remain independent of the detection backend.

See [architecture](docs/architecture.md), [detection engine](docs/detection-engine.md), and [threat model](docs/threat-model.md).

## Install and run (Windows PowerShell)

Requires Python 3.10 or newer.

```powershell
py -m pip install -e .
py -m invisiscan scan examples/sample_prompt.txt
```

Write a redacted copy:

```powershell
py -m invisiscan scan examples/sample_prompt.txt --redact-to redacted.txt
```

Scan clipboard text through standard input:

```powershell
Get-Clipboard | py -m invisiscan scan -
```

Get JSON output:

```powershell
py -m invisiscan scan examples/sample_prompt.txt --json
```

Scan added and modified files staged for the next Git commit:

```powershell
py -m invisiscan scan-git .
```

The staged scanner reads file contents from Git's index, so it checks what is actually staged rather than unstaged edits in the working tree. It skips deleted files, unsupported file types, symlinks, submodules, binary-looking files, and files above the configured size limit. An incomplete scan returns exit code 2; `--fail-on-findings` returns exit code 1 when findings are present. If no supported staged changes are found, the command reports that there was nothing to inspect rather than claiming the repository is clean.

For machine-readable output or CI use:

```powershell
py -m invisiscan scan-git . --json --fail-on-findings
py -m invisiscan scan-git . --sarif
```

Run tests:

```powershell
py -m unittest discover -s tests -v
```

## Security boundaries

- Regex and entropy matching can miss unknown formats and can flag harmless strings.
- A clean scan means only that no configured pattern matched.
- Staged Git scanning inspects added/modified index blobs only; it does not scan unstaged edits, deleted files, Git history, or untracked files. Run a normal directory scan for a broader working-tree review.
- InvisiScan does not intercept browser traffic, monitor applications, or automatically inspect clipboard changes.
- It does not upload content, call external reputation services, or submit prompts to AI providers.
- Combined mode starts a local Python child process and passes the supplied text over stdin; it makes no network request.
- The optional SecretShield package automatically enables runtime stream/logging protection when imported. InvisiScan isolates that import in a child process and disables those hooks before scanning.
- Redaction can alter meaning. Always inspect the generated copy before sharing.
- The original input remains unchanged; the CLI rejects using the same resolved path for input and redacted output.

## Project documents

- [Architecture](docs/architecture.md)
- [Detection engine](docs/detection-engine.md)
- [Threat model](docs/threat-model.md)
- [Integration notes](docs/integration-proposal.md)
- [Article 1: Why local-first prompt privacy?](articles/001-why-local-first-prompt-privacy.md)
- [Article 2: Inside InvisiScan](articles/002-inside-the-detection-engine.md)
- [Article 3: Two places secrets leak](articles/003-two-boundaries-one-privacy-toolkit.md)
- [Article 4: Why the SecretShield adapter uses a subprocess](articles/004-why-the-secretshield-adapter-uses-a-subprocess.md)
- [External publication pack](publishing/external-publication-pack.md) — platform-specific titles, tags, and submission notes.
- [Project announcement](docs/launch-announcement.md)

## Acknowledgements

InvisiScan optionally integrates the detection engine from **[SecretShield](https://github.com/Sam3360/secretshield)**, created and maintained by **[Samarth Chugh (@Sam3360)](https://github.com/Sam3360)**. Thanks to Samarth for building and maintaining SecretShield and for making it available under the MIT License.

The integration is provided through a separate optional package dependency and a InvisiScan-maintained adapter. SecretShield remains Samarth's independent project. Its attribution and MIT licence notice are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

InvisiScan is licensed under the MIT License. See [LICENSE](LICENSE). Third-party components retain their respective licences; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Visual Studio Code

The standalone **InvisiScan for Visual Studio Code** extension is published on the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=txvish.invisiscan). It has its own local TypeScript scanner, so Python, pip, and the separate CLI are not required to use the extension.

It scans selected text or the active editor when you invoke a command, then displays findings as editor diagnostics. Scanned content stays local; the extension does not monitor the clipboard, intercept AI requests, or modify editor contents. See the [extension guide](docs/vscode-extension.md) for usage, privacy details, and limitations.
