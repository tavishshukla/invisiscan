# SecretShield integration: implementation notes

## Goal

Connect PromptFence's AI pre-sharing workflow to a broader credential detector while keeping repository scanning and runtime redaction as separate workflows.

This integration is implemented as an optional backend on the `integrate/secretshield-engine` branch. It does not modify or merge code into Samarth Chugh's SecretShield repository.

## What is implemented in this branch

- PromptFence retains its built-in detection engine as the default.
- `--engine combined` runs PromptFence's built-in rules and SecretShield's detector.
- SecretShield is an optional dependency, installed with `py -m pip install -e ".[secretshield]"`.
- The adapter runs SecretShield in a short-lived child process because importing SecretShield enables process-wide stdout/stderr/logging wrappers.
- The child receives input over stdin and returns only match offsets and rule kinds. Raw matched values are not serialized in the child response.
- PromptFence validates offsets, normalizes findings, merges overlaps, and performs redaction itself.
- Adapter parsing tests cover valid findings, entropy severity, malformed JSON, and invalid offsets.

## What remains separate

SecretShield's existing features remain in its own package and repository:

- Multi-language repository scanning
- Staged Git scanning and commit hooks
- Runtime stdout/stderr/logging protection
- Auto-Fix and rotation guidance
- GitHub Actions and SARIF output

PromptFence does not reimplement these features. It uses SecretShield's detector as an additional source of findings for user-supplied text.

## Why the adapter uses a child process

SecretShield's package import automatically enables runtime output protection. That is an intentional part of its API, but it would be an unwanted global side effect inside PromptFence. The adapter therefore starts a child interpreter, imports SecretShield there, disables its stream/logging hooks immediately, and calls its detector in isolation.

The parent process never imports SecretShield. The child returns only offsets and rule kinds, not matched values. A timeout and strict offset validation guard the process boundary.

## Installation and use

```powershell
py -m pip install -e ".[secretshield]"
py -m promptfence scan examples/sample_prompt.txt --engine combined
py -m promptfence scan examples/sample_prompt.txt --engine combined --redact-to redacted.txt
```

The default mode remains dependency-free:

```powershell
py -m pip install -e .
py -m promptfence scan examples/sample_prompt.txt
```

## License and attribution

SecretShield's repository declares the MIT License and its package metadata declares MIT. This integration consumes the published `secretshield` package as an optional dependency; it does not copy its source code. Project: [Sam3360/secretshield](https://github.com/Sam3360/secretshield).

## Before calling this production-ready

- Run PromptFence's full unit suite on the branch.
- Install the optional dependency in a clean Python environment and run combined-mode tests end to end.
- Compare detections on a synthetic positive/negative corpus.
- Confirm no raw matched values appear in normal or JSON reports.
- Test Windows PowerShell, Linux, and macOS process behavior.
- Review timeout behavior and large-input performance.
- Ask Samarth to review the integration design and coordinate any cross-project announcement.

This is an initial integration milestone, not a claim that both repositories have been officially merged or jointly maintained.
