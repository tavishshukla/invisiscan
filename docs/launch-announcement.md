# PromptFence — project announcement

PromptFence is an early-stage, local-first privacy scanner for text people prepare to share with AI tools.

Developers often paste source code, logs, stack traces, and configuration snippets into AI assistants. Those snippets can accidentally include API keys, passwords, bearer tokens, email addresses, or phone numbers.

PromptFence provides a small pre-sharing check:
- scans a local text file or standard input;
- applies transparent, explainable pattern rules;
- reports masked findings with rule IDs and severity;
- can write a separate redacted copy for manual review.

It is a Python command-line prototype. It does not monitor browsers, intercept network traffic, or guarantee that a clean scan contains no sensitive information. The project is focused on understanding the engineering trade-offs behind local privacy checks: detection coverage, false positives, safe output, and testability.

**Repository:** https://github.com/tavishshukla/promptfence

**Technical articles:**
- [Why build a local-first prompt privacy checker?](../articles/001-why-local-first-prompt-privacy.md)
- [Inside PromptFence's detection pipeline](../articles/002-inside-the-detection-engine.md)

Feedback is welcome, especially on detection test cases, false positives, and clearly documented limitations. Please use synthetic examples only; do not post real credentials or private information in issues.
