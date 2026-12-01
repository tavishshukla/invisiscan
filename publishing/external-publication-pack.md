# External publication pack

The project has two technical article tracks. Article 004 is the integration case study; article 005 covers safe reporting and export formats.

## Primary integration article

Use [Why I isolated a security scanner in a subprocess instead of importing it directly](../articles/004-why-the-secretshield-adapter-uses-a-subprocess.md) as the integration article. It describes the SecretShield process-boundary decision and its trade-offs.

## Reporting and SARIF article

Use [Designing privacy-preserving reports for a secret scanner](../articles/005-designing-privacy-preserving-scanner-reports.md) as the reporting article. It discusses masked previews, source locations, SARIF export, incomplete-scan exit codes, and the limits of span-based redaction. The article does not claim that SARIF has been uploaded to GitHub Code Scanning.

## DEV Community

- Suggested title: Designing Privacy-Preserving Reports for a Secret Scanner
- Suggested tags: python, security, opensource, devtools
- Opening angle: a scanner can discover a secret and then leak it again by printing the full match; explain how report fields can be useful without reproducing it.
- Include a synthetic terminal example and explain the SARIF/export boundary.

## Hashnode

- Suggested title: Masked Findings, Source Locations, and SARIF: Building Safer Scanner Reports
- Suggested tags: Python, Security, Open Source, Developer Tools
- Suggested excerpt: PromptFence separates detection from reporting and redaction. Its text, JSON, and SARIF outputs carry a masked preview and remediation context rather than the complete matched value.
- Link the CLI reference and threat model.

## Medium

- Suggested title: A Security Scanner Should Not Repeat the Secret It Found
- Suggested topics: Software Engineering, Python, Cybersecurity
- Use the reporting article as a narrative about output design, then explain why SARIF is an export format rather than an automatic upload integration.
- Keep the limitations and false-positive warning visible.

## HackerNoon

- Suggested title: How to Design Useful Secret-Scanner Reports Without Leaking the Secret
- Suggested angle: a practical engineering case study covering finding metadata, character offsets, overlap handling, redaction, and incomplete-scan exit codes.
- Do not claim formal SARIF validator results or automated GitHub Code Scanning upload.

## Publication status

The articles and platform-specific drafts are committed to GitHub. They have **not** been submitted or published on DEV, Hashnode, Medium, or HackerNoon. Those platforms require posting through an account controlled by the author, and no publishing account is connected here.

## Publishing checklist

- Use an age-appropriate public profile and follow each platform's account rules.
- Do not include a school name, personal phone number, home address, or private email.
- Keep the public project contact route separate from personal contact details.
- Describe the integration accurately: PromptFence optionally uses SecretShield's detector; the two repositories have not been merged and this is not an official joint project.
- Add external article URLs to this file only after publication.
- Do not claim that a platform accepted or published a submission until its page is live.
