# Why build a local-first prompt privacy checker?

*Technical article draft — review before publication.*

AI assistants are useful partly because users can provide context: source code, stack traces, configuration files, and logs. That context can also contain information that was never meant to be shared, such as API keys, passwords, email addresses, or phone numbers.

PromptFence explores a narrow intervention point: inspect text locally before a user manually sends it to an external service. The first version is a command-line tool. It reads a UTF-8 file or standard input, evaluates a transparent set of pattern rules, and reports structured findings with masked previews. An optional redaction pass writes a separate copy.

The design is intentionally modest. A regular expression can recognize a familiar token shape, but it cannot prove that the value is valid or detect every secret. A clean scan means only that the configured rules did not match. It is not a security certification.

The local-first property is also specific: the current scanner makes no network requests and does not submit scanned content to a remote classifier. That reduces one additional disclosure path, but it does not control what happens after a user pastes text into another application.

The engineering challenge is not making a polished warning screen. It is building rules that are testable, keeping raw matches out of reports, preserving correct offsets during redaction, documenting false positives, and making the tool's limits clear.

This article should be published only after the implementation and examples have been reviewed.
