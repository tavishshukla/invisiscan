# Detection engine

## Rule model

The CLI and extension load the same built-in registry. Each rule has a stable ID, title, category, severity, confidence, explanation, pattern, and remediation note. Rules that match surrounding context use a capture group to locate the sensitive span. Findings record source locations and fully redacted evidence. Confidence describes how indicative the pattern is, while severity reflects the impact of the match type. Neither score verifies a credential.

The CLI modules configuration and the invisiscan.modules extension setting both accept credential, personal information, and network identifier as category keys. Set the value to false to disable that category. Disabling credential in the CLI also suppresses the credential-only SecretShield backend.

## Built-in rules

| Rule ID | Intended signal | Default severity |
| --- | --- | --- |
| private_key_block | Complete PEM private-key block | HIGH |
| private_key_header | Private-key header when a complete block is not available | HIGH |
| github_token | Recognisable GitHub token prefixes | HIGH |
| gitlab_token | GitLab personal access-token prefix | HIGH |
| aws_access_key | AWS access-key ID shape | HIGH |
| openai_style_key | Common AI-service-style sk- key shape | HIGH |
| google_api_key | Google API-key shape | HIGH |
| slack_token | Slack token prefixes | HIGH |
| stripe_secret_key | Stripe live/test secret-key prefixes | HIGH |
| npm_token | npm token prefix | HIGH |
| jwt | Three-part JWT shape | HIGH |
| bearer_token | Bearer authentication value | HIGH |
| database_connection_string | Password portion of common database URI schemes | HIGH |
| cloud_secret_assignment | AWS/Azure/client secret assignments | HIGH |
| credential_assignment | Values assigned to token, password, secret, or API-key fields | HIGH |
| email_address | Email-address shape | MEDIUM |
| india_mobile | Likely Indian mobile number | MEDIUM |
| ipv4_address | IPv4 address in logs or diagnostics | LOW |

These are shape-based heuristics, not credential verification. For example, matching a GitHub-looking prefix does not prove that the value is valid, active, or accepted by GitHub. Some formats change over time, and unknown formats may not match.

## Context and placeholders

Assignment rules allow common identifier prefixes, quoted values, whitespace, and JSON/environment-style assignments. A narrow placeholder filter ignores a few exact values such as YOUR_API_KEY and change_me when they occur in credential assignments. It does not suppress every match containing words such as example or test.

The exact-value allowlist is configurable and deliberately broad in effect: a listed value is suppressed wherever that exact value appears. Treat it as a security-sensitive exception.

## Test expectations

Each rule should have synthetic positive examples and harmless negative examples. The test suite also exercises overlap merging, Unicode-safe character offsets, line/column calculation, placeholders, reports, redaction, configuration, and file scanning.

Passing tests demonstrate the tested behavior only. They do not establish complete detection coverage. Entropy-based findings from the optional SecretShield engine are a separate heuristic and should be reviewed carefully.
