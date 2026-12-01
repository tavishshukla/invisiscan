# Detection engine

## Rule model

Each rule is metadata plus a compiled regular expression:

- `rule_id`: stable machine-readable identifier
- `title`: concise report label
- `category`: credential or personal information
- `severity`: initial review priority
- `explanation`: why the match may matter
- `pattern`: compiled Python regular expression
- `secret_group`: optional named or numbered capture group containing only the sensitive value

The registry is explicit in `detector.py`. This makes the initial rules auditable and avoids hidden remote classification.

## Scan flow

1. The CLI reads UTF-8 text from a file or standard input.
2. The detector runs each configured expression over the same immutable string.
3. Every match becomes a `Finding` with character offsets.
4. The preview is masked before the finding is returned.
5. Overlapping findings are merged into one redaction span.
6. The CLI formats the findings and optionally writes a separate redacted copy.

## Current rule coverage

| Rule | What it attempts to identify |
| --- | --- |
| `private_key_header` | Common PEM private-key header |
| `github_token` | Recognizable GitHub token prefixes |
| `gitlab_token` | Recognizable GitLab personal access-token prefix |
| `aws_access_key` | AWS access-key ID shape |
| `openai_style_key` | AI-service-style API key shape |
| `bearer_token` | Bearer token values |
| `credential_assignment` | Values assigned to password/token/secret-like fields |
| `email_address` | Email address shape |
| `india_mobile` | Likely Indian mobile number |

These are format heuristics, not validation. Matching an AWS key-shaped string does not prove that it is a real or active credential.

## False positives and false negatives

A regular expression can match an innocent example string (false positive) or miss an unfamiliar credential format (false negative). Context-sensitive rules, test fixtures, and user review are necessary. A scan with zero findings means only that no current rule matched.

The tests include positive samples for supported formats and negative samples for short or unrelated strings. This is a starting point, not a comprehensive benchmark.

## Engineering safeguards

- Credential assignment rules capture only the value, so the report masks the sensitive portion rather than the field name.
- Redaction applies spans right-to-left so earlier offsets remain valid.
- The CLI rejects a redaction destination that resolves to the same path as its input.
- Tests cover multiple matches and verify that source files are not overwritten.

## Next improvements

- Expand provider-specific patterns using documented formats and synthetic test fixtures.
- Add a configurable rule registry and explicit allowlist mechanism.
- Add confidence metadata only when it can be justified and tested.
- Add property-based tests for offset and redaction invariants.
