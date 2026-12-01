# Threat model and safety boundaries

## Security objective

Reduce accidental disclosure of common secrets and personal identifiers when a user manually prepares text for an external AI service.

## Assets

- API keys, access tokens, passwords, and private-key material.
- Personal identifiers such as email addresses and phone numbers.
- The user's original input and the redacted output.

## Trust boundaries

The current trust boundary is the local process. Input is read from a local UTF-8 file or standard input. Detection and redaction run in-process. No content is transmitted to a remote service by PromptFence.

## In scope

- Recognizing a limited set of common credential and identifier patterns.
- Displaying masked previews and explanations.
- Producing a separate redacted copy on explicit request.

## Out of scope

- Network interception, browser extensions, or automatic clipboard monitoring.
- Detecting every form of personal or confidential information.
- Verifying whether a credential is valid, active, or compromised.
- Judging the privacy policy of an AI provider.
- Protecting text after it has been shared.

## Threats and mitigations

| Threat | Current mitigation | Remaining risk |
| --- | --- | --- |
| User pastes a recognizable token into a prompt | Pattern rules flag known formats | Unknown formats can pass |
| Report accidentally displays the full match | Masked previews are used | Other output paths must preserve this invariant |
| Redaction shifts later offsets | Apply replacements right-to-left | Overlap logic needs continued testing |
| User mistakes a clean scan for proof | Report includes a limitation notice | User may still over-trust the result |
| User overwrites source data | CLI writes to an explicit separate path | User can still choose the same path |

## Safe-use statement

PromptFence is a review aid, not a data-loss-prevention guarantee. Users must inspect the findings and redacted output. A clean result must never be interpreted as proof that a prompt contains no sensitive information.
