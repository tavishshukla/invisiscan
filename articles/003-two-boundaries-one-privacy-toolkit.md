# Two places secrets leak: your codebase and your AI prompts

*Technical article · PromptFence*

Developers have learned to treat credentials in source code as a security problem. API keys, passwords, access tokens, and private keys should not be committed to a repository. Secret scanners, pre-commit hooks, and CI checks help catch those mistakes before they spread.

But there is another disclosure point that those controls do not automatically cover: the text a developer copies into an AI assistant.

A stack trace, configuration file, terminal log, or code snippet can contain the same credentials that a repository scanner would flag. When that text is pasted into a separate application, the original Git workflow may be completely outside the loop.

These are two different boundaries. Treating them as one problem leaves a gap.

## Boundary one: code and repository workflows

Repository secret scanners inspect files, directories, staged changes, or repository history. A pre-commit hook can stop a detected value from entering a commit. CI scanning can provide another check after changes are pushed.

Those controls are useful, but their scope matters. A Git hook sees the files and changes it is configured to inspect. It does not necessarily see the separate text someone copies into a browser, chat window, issue tracker, or support ticket.

## Boundary two: information shared with AI tools

AI prompts often contain context that makes a question answerable: source snippets, logs, configuration, error output, and sample data. That context can also contain credentials or personal information.

PromptFence focuses on this pre-sharing step. It scans text supplied by the user, reports pattern matches with explanations and masked previews, and can write a separate redacted copy. The current scanner is local-first: it does not send the supplied text to a remote scanning service.

It is intentionally a manual check, not a browser extension or network firewall. A clean scan only means that no configured rule matched. It does not prove that the text contains no sensitive information.

## Why one scanner cannot automatically replace the other

A repository scanner and a prompt scanner may share detection logic, but they have different input sources and different actions.

A repository tool may need to inspect staged Git diffs, exclude generated directories, return a non-zero exit code, and block a commit. A prompt tool needs to accept a snippet or file, show a human-readable explanation, and produce a redacted copy without overwriting the original.

Combining them into one command without preserving those boundaries can make the tool harder to reason about. The better design is a shared detection layer with separate adapters.

## A practical integration architecture

A combined privacy toolkit could be structured like this:

```text
               shared rule definitions
                        |
                detection engine
                        |
              structured findings
                 /           \
                /             \
       repository adapter   prompt adapter
       staged diff / files  text / stdin / file
               |                 |
       block or report      explain / redact
```

The shared layer should own rule identifiers, categories, severities, explanations, matching behavior, and redaction semantics. The adapters should own their workflow-specific behavior.

A stable JSON output format can help connect tools written in different languages. For example, a repository scanner could invoke a shared scanner process and consume structured findings, while a prompt interface could use the same result model directly. Before sharing a rule pack, both sides should agree on how offsets are measured, what exactly gets masked, and how overlapping matches are handled.

The integration also needs a common test corpus. Every rule should have positive fixtures that must match and negative fixtures that must not. Both adapters should run the same fixtures so a change that improves one workflow does not silently break the other.

## The engineering details matter

A useful scanner should avoid printing complete secrets in normal reports. Redaction should operate on the exact sensitive span rather than masking harmless context such as a variable name. When replacements use offsets into the original text, they should be applied from right to left so earlier offsets remain valid.

False positives also need an explicit policy. Placeholders, environment-variable references, documentation examples, and deliberately fake test values should be considered in the rule design. Suppression mechanisms should be narrow and auditable rather than turning entire directories or file types into blind spots.

Finally, the scanner should be honest about what it cannot see. Regex-based rules recognize known shapes; they do not prove that a credential is active, and they cannot recognize every unknown secret format.

## A layered approach

Repository scanning helps reduce accidental exposure through source-control workflows. Prompt scanning helps reduce accidental exposure when developers share context with AI tools. Neither replaces careful handling, least-privilege credentials, rotation, or provider-side controls.

The interesting engineering opportunity is not to make one tool pretend to do everything. It is to share the reliable parts — rules, findings, redaction, and tests — while keeping the user-facing workflows separate.

That is the foundation for a privacy toolkit that protects more than one boundary without hiding its limitations.

## Project

PromptFence is an early local-first prototype for scanning text before it is shared with AI services. It currently supports UTF-8 files and standard input, heuristic pattern rules, human-readable and JSON reports, and optional redacted output.

- Source: https://github.com/tavishshukla/promptfence
- Architecture: https://github.com/tavishshukla/promptfence/blob/main/docs/architecture.md
- Threat model: https://github.com/tavishshukla/promptfence/blob/main/docs/threat-model.md

The project is experimental. Review findings manually and never treat a clean scan as proof that content is safe.
