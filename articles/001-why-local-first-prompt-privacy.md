# Why build a local-first prompt privacy checker?

*Published in the PromptFence project documentation.*

AI assistants are useful partly because users can provide context: source code, stack traces, configuration files, and logs. That context can also contain information that was never meant to be shared, such as API keys, passwords, email addresses, or phone numbers.

PromptFence explores a narrow intervention point: inspect text locally before a user manually sends it to an external service. The first version is a command-line tool. It reads a UTF-8 file or standard input, evaluates a transparent set of pattern rules, and reports structured findings with masked previews. An optional redaction pass writes a separate copy.

The design is intentionally modest. A regular expression can recognize a familiar token shape, but it cannot prove that the value is valid or detect every secret. A clean scan means only that the configured rules did not match. It is not a security certification.

The local-first property is also specific: the current scanner makes no network requests and does not submit scanned content to a remote classifier. That reduces one additional disclosure path, but it does not control what happens after a user pastes text into another application.

The engineering challenge is not making a polished warning screen. It is building rules that are testable, keeping raw matches out of reports, preserving correct offsets during redaction, documenting false positives, and making the tool's limits clear.

## Design references

- [GitHub's custom-pattern reference](https://docs.github.com/en/code-security/reference/secret-security/custom-patterns) describes how secret patterns use surrounding context and explicit test strings.
- [Yelp's detect-secrets](https://github.com/Yelp/detect-secrets) documents a plugin-and-filter approach to balancing detection coverage and false positives.

These projects are useful references, not dependencies. PromptFence is a small educational prototype and does not claim equivalent coverage.

## Try it

See the [README](../README.md) for installation and example commands. The [threat model](../docs/threat-model.md) describes what the current prototype does and does not protect against.
