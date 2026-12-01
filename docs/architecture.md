# Architecture

PromptFence is a local text-processing pipeline with two selectable detection sources.

```text
UTF-8 file or stdin
       -> CLI input adapter
       -> selected detection engine(s)
          |-> PromptFence built-in rules
          \-> optional SecretShield child process
       -> normalized list[Finding]
       -> overlap resolution
          |-> text/JSON serializer
          \-> redaction engine -> separate output file
```

## Module boundaries

- `cli.py` handles arguments, input/output, engine selection, and exit codes.
- `detector.py` owns PromptFence's rule registry, matching, finding records, masking, and deterministic overlap merging.
- `secretshield_adapter.py` invokes the optional SecretShield detector in an isolated child process and converts its value-free output into PromptFence findings.
- `redaction.py` consumes offsets from findings and produces a modified copy.
- `report.py` serializes findings for people or downstream tools.

The default engine uses PromptFence's built-in rules only. The combined engine adds SecretShield's detector when the optional dependency is installed.

## Why the child process?

Importing the SecretShield package automatically enables wrappers for stdout, stderr, and Python logging. That behavior is useful for SecretShield's runtime-protection use case, but PromptFence only needs its detection functions. A child process isolates those process-global changes from PromptFence itself.

The child receives the input over standard input. It returns only match offsets and detector rule kinds as JSON; it does not return matched secret values. PromptFence validates offsets and creates its own masked findings. The process is local and has a timeout.

This integration uses SecretShield as an optional package dependency. It does not copy SecretShield source files or modify Samarth Chugh's repository. The package is MIT-licensed; see the [SecretShield repository](https://github.com/Sam3360/secretshield).

## Finding data model

A finding contains a stable rule identifier, human-readable title, category, severity, explanation, start/end character offsets, and a masked preview. Offsets refer to the original Python string, not byte offsets in the UTF-8 file. SecretShield findings use a `secretshield.` rule-ID prefix so their origin is visible.

## Redaction algorithm

Findings are merged to avoid applying overlapping replacements twice. The final spans are applied in descending start-offset order. Replacing a later span first means earlier offsets remain valid. The source string is immutable, so the function builds and returns a new string; the original file is not overwritten by the CLI.

## Why local-first?

The scanner inspects text before it is sent anywhere. No remote scanning API is used. In combined mode, the optional detector runs in a local child process and receives text over stdin. Neither engine sends scanned content to a network service.

## Deliberate trade-offs

Regex and entropy rules are heuristics. They can miss unknown formats and flag harmless strings. SecretShield's broader rules improve coverage but do not make a clean scan proof that content is safe. The optional dependency also adds process-startup overhead. The default PromptFence-only mode remains lightweight and dependency-free.
