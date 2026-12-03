# Changelog

## 0.4.0

- Shared built-in rule registry for the CLI and VS Code extension, with confidence and fully redacted evidence in normalized findings.
- Added cancellable workspace scans, multi-root support, ignore handling, dynamic file limits, and incremental filesystem updates to the extension.
- Kept the optional Python SecretShield backend and included confidence and end locations in its normalized findings.

Notable changes to InvisiScan are recorded here.

## Unreleased

### Added
- Expanded built-in patterns for common provider tokens, JWTs, database URI passwords, cloud secret assignments, private-key blocks, and IPv4 addresses.
- Validated JSON configuration with engine selection, rule toggles, severity overrides, exact-value allowlisting, custom file types, and literal custom rules.
- Bounded directory scanning, exclusion patterns, file-location metadata, and explicit incomplete-scan reporting.
- JSON and SARIF 2.1.0 reporting with masked values and remediation guidance.
- Safer redaction destination handling and an opt-in overwrite flag.
- Cross-platform Python test matrix and contributor/security documentation.

### Changed
- Reports now include source locations, detection engine, and remediation hints.
- Directory scanning skips symlinks, unsupported formats, binary-looking data, generated folders, and oversized files.
- The SecretShield adapter validates response shape and known rule kinds, applies input/output checks, and retains its subprocess timeout.

### Limitations
- Detection is heuristic and does not validate credentials.
- Custom rules are literal strings, not arbitrary regular expressions.
- Directory redaction, SARIF upload automation, and formal performance baselines are not included.
