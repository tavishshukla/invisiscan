# Why I isolated a security scanner in a subprocess instead of importing it directly

*An engineering note from PromptFence*

When two Python tools share a detection engine, importing one package from the other sounds like the obvious integration. It is usually the first thing I try. But package imports can do more than define functions and classes: they can change process-wide state.

That became an important design consideration while integrating [SecretShield](https://github.com/Sam3360/secretshield) with [PromptFence](https://github.com/tavishshukla/promptfence).

## The two tools solve different problems

SecretShield is a local-first developer security tool. Its feature set includes source scanning, runtime redaction for Python output and logging, Git hooks, and CI integration.

PromptFence focuses on a different moment: reviewing text before a user shares it with an AI assistant. It accepts a text file or standard input, reports possible credentials and personal information, and can write a separate redacted copy.

The tools overlap in credential detection, so reusing a mature detector is more sensible than maintaining two unrelated collections of patterns.

## The hidden cost of a direct import

SecretShield's package enables runtime protection when imported. It wraps `sys.stdout` and `sys.stderr` and installs a logging record factory so that output can be redacted automatically.

That is intentional behavior for a package whose purpose includes runtime output protection. But PromptFence does not want an optional detection backend to silently change the terminal streams or logging behavior of the PromptFence process.

A direct import would couple two unrelated runtime responsibilities:

```text
PromptFence process
    |
    +-- CLI and report output
    |
    +-- SecretShield import
            |
            +-- stdout wrapper
            +-- stderr wrapper
            +-- logging factory change
```

The issue is not that the behavior is inherently bad. It is that the side effect is broader than the interface PromptFence needs.

## A small process boundary

The integration therefore runs SecretShield's detector in a short-lived child process.

```text
PromptFence parent process
    |
    | text over stdin
    v
Child Python process
    |
    +-- import SecretShield
    +-- immediately disable runtime wrappers
    +-- run detector
    +-- return JSON offsets + rule kinds
    |
    v
PromptFence parent process
    |
    +-- validate offsets
    +-- normalize findings
    +-- merge overlaps
    +-- produce masked report / redacted copy
```

This gives the integration a narrow interface. The child returns the start and end positions of each match and the detector's rule kind. It does not serialize the matched value into its JSON response.

The parent validates that offsets are integers, that each span is non-empty, and that no span extends beyond the original input. It then creates PromptFence finding objects and performs redaction using its own redaction engine.

## Why not use a temporary file?

A temporary file would also allow two programs to communicate, but it introduces another copy of the user's text on disk. Standard input is sufficient for this use case and avoids writing an intermediate source file.

The child process is local. The text is not sent to a remote service. The adapter also has a timeout and avoids echoing child-process error output into the user's terminal.

## Trade-offs

A subprocess is not free. Starting a Python interpreter adds latency and requires the optional package to be installed in the same environment. For short snippets, that overhead is acceptable for the isolation it provides; for very large files or repeated interactive scans, a persistent worker protocol could be evaluated later.

There is also a versioning concern. PromptFence relies on SecretShield's detector API and match fields. The optional dependency is version-bounded, and the integration has tests for value-free result parsing and live detection. A future upstream API change should be handled deliberately rather than silently accepted.

The approach does not make detection perfect. Both pattern matching and entropy checks are heuristic. They can miss unknown formats and can flag harmless values. The integration is a broader signal, not a guarantee that a prompt is safe.

## What is integrated today

PromptFence keeps its own detector as the default, dependency-free engine. Users can install the optional SecretShield backend and select combined mode:

```powershell
py -m pip install -e ".[secretshield]"
py -m promptfence scan examples/sample_prompt.txt --engine combined
```

The combined mode merges findings from both detectors and uses PromptFence's report and redaction pipeline. It does not add SecretShield's Git hooks, Auto-Fix, runtime output protection, or CI scanner to PromptFence; those remain features of SecretShield itself.

The implementation is covered by two CI jobs: one tests the default installation, and another installs the optional backend and exercises combined mode.

## Takeaway

The most maintainable integration is not always the one with the fewest lines of code. A process boundary can be a useful engineering tool when a dependency has global side effects that the caller does not want.

In this case, a small JSON interface lets PromptFence reuse SecretShield's detector while keeping terminal handling, reporting, and redaction under PromptFence's control.

## Projects

- [PromptFence source code](https://github.com/tavishshukla/promptfence)
- [SecretShield source code](https://github.com/Sam3360/secretshield)
- [PromptFence integration implementation](https://github.com/tavishshukla/promptfence/pull/1)

The integration is optional and local. Review the findings manually; no scan can prove that content is safe to share.
