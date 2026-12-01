# Architecture

PromptFence 0.1 is a local, synchronous text-processing pipeline.

```text
UTF-8 file or stdin
       -> CLI input adapter
       -> detector.scan_text()
       -> list[Finding]
          |-> text/JSON serializer
          \-> redaction engine -> separate output file
```

## Module boundaries

- `cli.py` handles arguments, input/output, and exit codes.
- `detector.py` owns the rule registry, matching, finding records, masking, and overlap merging.
- `redaction.py` consumes offsets from findings and produces a modified copy.
- `report.py` serializes findings for people or downstream tools.

The detector does not read files, print output, or make network requests. This separation makes the matching engine independently testable.

## Finding data model

A finding contains a stable rule identifier, human-readable title, category, severity, explanation, start/end character offsets, and a masked preview. Offsets refer to the original Python string, not byte offsets in the UTF-8 file.

## Redaction algorithm

Findings are applied in descending start-offset order. Replacing a later span first means earlier offsets remain valid. The source string is immutable, so the function builds and returns a new string; the original file is not overwritten by the CLI.

## Why local-first?

The scanner's job is to inspect the text before it is sent anywhere. Sending the text to a remote scanning API would create another disclosure point. The current implementation uses only the Python standard library and has no network dependency.

## Deliberate trade-offs

Regex rules are deterministic and explainable, but they do not understand semantic context. This prototype favors transparent behavior over claiming broad detection coverage. Later versions can add configurable rules and context-aware review without changing the CLI/report boundary.
