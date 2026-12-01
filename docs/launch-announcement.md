# PromptFence — project announcement

PromptFence is an alpha, local-first privacy scanner for text people prepare to share with AI tools.

Developers often paste source code, logs, stack traces, and configuration snippets into AI assistants. Those snippets can accidentally include API keys, passwords, bearer tokens, personal identifiers, database connection credentials, or private-key material.

PromptFence is a manual pre-sharing check. It can scan UTF-8 files, standard input, and supported files in a directory; report masked findings with rule IDs, severity, explanations, source locations, and remediation hints; and write a separate redacted copy. It can export text, JSON, and SARIF 2.1.0 reports. A validated JSON config supports rule toggles, severity overrides, exact-value allowlists, file type selection, and literal custom rules.

The default engine is dependency-free. An optional SecretShield backend runs in a child process so its import-time output/logging hooks do not alter the PromptFence parent process.

PromptFence does not monitor browsers, intercept network traffic, inspect clipboard changes automatically, or guarantee that a clean scan contains no sensitive information. Its rules are heuristics and do not verify whether a credential is active. Redaction is span-based, not syntax-aware; inspect any resulting file before using it.

**Repository:** https://github.com/tavishshukla/promptfence

**Technical articles:**
- articles/001-why-local-first-prompt-privacy.md
- articles/002-inside-the-detection-engine.md
- articles/004-why-the-secretshield-adapter-uses-a-subprocess.md
- articles/005-designing-privacy-preserving-scanner-reports.md

Feedback is welcome, especially on synthetic detection test cases, false positives, and clearly documented limitations. Do not post real credentials or private information in issues.
