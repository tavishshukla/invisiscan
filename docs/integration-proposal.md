# SecretShield integration: implementation notes

## Goal

Connect PromptFence's AI pre-sharing workflow to a broader credential detector while keeping repository scanning and runtime redaction as separate workflows.

The initial integration is implemented and merged into PromptFence's `main` branch. It does not modify or merge code into Samarth Chugh's SecretShield repository.

## What is implemented

- PromptFence retains its built-in detection engine as the default.
- `--engine combined` runs PromptFence's built-in rules and SecretShield's detector.
- SecretShield is an optional dependency, installed with `py -m pip install -e ".[secretshield]"`.
- The adapter runs SecretShield in a short-lived child process because importing SecretShield enables process-wide stdout/stderr/logging wrappers.
- The child receives input over stdin and returns only match offsets and rule kinds. Raw matched values are not serialized in the child response.
- PromptFence validates offsets, normalizes findings, merges overlaps, and performs redaction itself.
- Adapter parsing tests cover valid findings, entropy severity, malformed JSON, and invalid offsets.
- CI has separate jobs for the dependency-free core and the optional combined backend. Both jobs passed on the integration pull request.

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

- Run the integration on Windows PowerShell, Linux, and macOS.
- Compare detections on a larger synthetic positive/negative corpus.
- Review false-positive behavior from entropy-based matches.
- Review timeout behavior and large-input performance.
- Coordinate with Samarth before describing this as an official joint project or announcing a collaboration.

This is a working optional detector integration in PromptFence. It is not an official merge of the two repositories or a claim of joint maintenance.
