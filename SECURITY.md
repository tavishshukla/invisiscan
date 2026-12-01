# Security policy

## Supported versions

Security fixes are developed against the latest code on the default branch. There are no older supported release branches yet.

## Reporting a vulnerability

Please do not publish an exploitable vulnerability or include real credentials in a public issue.

Use GitHub's private vulnerability reporting feature for this repository when it is available. If private reporting is unavailable, open a minimal public issue that asks maintainers for a private reporting route without including exploit details, personal information, or secrets.

Do not send passwords, access tokens, private keys, phone numbers, school details, or home addresses in a report.

## Scope

Relevant reports include secret disclosure in reports/logs, unsafe file writes, symlink/path handling, regex denial-of-service risks, child-process boundary failures, configuration validation bypasses, and unexpected network transmission.

PromptFence is experimental. Its detection rules are not a guarantee that text is safe to share.
