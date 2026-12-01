# Architecture

PromptFence is a local text-processing pipeline with separate input, detection, reporting, and redaction responsibilities.

~~~text
file / stdin / directory
          |
          v
    bounded input adapter
          |
          v
      detection engine
      |              |
 built-in rules   optional SecretShield
      |            child process
      +------|-------+
             v
      normalized findings
             |
      overlap resolution
       /           \
 JSON / text / SARIF  redaction
                         |
                 separate output file
~~~

## Module boundaries

- **cli.py** parses options, loads configuration, chooses input/output adapters, and maps outcomes to exit codes.
- **scanner.py** reads bounded UTF-8 files, walks directories without following symlinks, skips unsupported/binary files, and annotates findings with source paths.
- **config.py** validates a small JSON configuration schema before the detector uses it.
- **detector.py** owns built-in rules, literal custom rules, finding records, location metadata, and deterministic overlap merging.
- **secretshield_adapter.py** invokes the optional SecretShield detector in a child process and validates its value-free JSON response.
- **report.py** serializes findings as text, JSON, or SARIF 2.1.0.
- **redaction.py** consumes character offsets and produces a new string.

The default engine uses only the Python standard library. The optional combined engine requires the bounded SecretShield package version declared in pyproject.toml.

## Process boundary

SecretShield enables runtime stream/logging protection when imported. PromptFence launches a short-lived child interpreter rather than importing that package in the CLI process. The child receives source text through stdin and emits only match offsets and rule kinds. PromptFence validates the output and owns its report and redaction behavior.

The child is invoked with an argument list, not a shell command, and has a timeout. The input and parsed response have explicit limits. The parent never echoes child stderr into the terminal. This is process isolation, not a sandbox: the child runs with the same user permissions as PromptFence.

## Finding model

A finding contains a stable rule ID, title, category, severity, explanation, character offsets, masked preview, engine, optional source path, line/column, and remediation guidance. Offsets refer to the original Python string.

## Detection and redaction

Built-in expressions are fixed and reviewed in source. User-provided custom rules are literal strings, not regexes, because the standard library regex engine has no per-match timeout. Findings are merged before redaction. Replacements are applied in descending offset order.

## Deliberate limits

Regex and literal detection are heuristics. They do not validate whether a credential is active, and they cannot identify every sensitive value. Directory scans are bounded by file size and file count. Redaction is not syntax-aware and does not validate structured output. A clean scan is not proof that content is safe to share.
