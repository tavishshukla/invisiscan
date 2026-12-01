# Integration proposal: a shared privacy engine

## Goal

Connect PromptFence's AI pre-sharing workflow with a repository secret-scanning workflow without collapsing their distinct responsibilities into one opaque command.

This document is a proposal. It does not claim that an integration with another project has been implemented.

## Product boundaries

### PromptFence adapter
- Accepts text from a UTF-8 file or standard input.
- Reports potential credentials and personal information.
- Shows rule explanations and masked previews.
- Can write a separate redacted copy.
- Does not intercept browser traffic or automatically monitor other applications.

### Repository adapter
- Accepts staged changes, tracked files, or an explicitly selected repository path.
- Can return a failing exit code when policy says a finding should block a commit or build.
- Must define behavior for deleted files, binary files, generated directories, symlinks, and diff context.
- Must not silently skip data without reporting exclusions.

## Shared core contract

The two adapters should consume the same conceptual rule and finding model.

A rule should define:
- Stable rule ID
- Human-readable title
- Category
- Severity
- Explanation
- Pattern or matcher implementation
- Exact span to mask, when applicable

A finding should define:
- Rule ID
- Category and severity
- Start and end offsets against the original input
- Masked preview
- Explanation suitable for a developer reviewing the result

Avoid putting raw matched secrets into logs, telemetry, or default JSON output.

## Cross-language integration options

Choose one after inspecting the other project's implementation and license:

1. **Shared JSON rule pack:** both scanners consume the same declarative rules and fixture corpus. This is usually the least invasive option when the projects use different languages.
2. **Local JSON process interface:** one scanner invokes the other as a local process and consumes versioned JSON output over stdin/stdout. This is easy to prototype but needs strict versioning and error handling.
3. **Shared library:** use only if both projects have compatible runtimes, packaging expectations, and licenses.

Do not copy code or import another project's implementation before checking its license and obtaining the owner's agreement.

## Required compatibility tests

- Same fixture set produces equivalent rule IDs and severity classifications.
- Redaction masks the intended secret span, not surrounding labels.
- Multiple findings do not cause offset drift.
- Overlapping findings have deterministic behavior.
- Placeholder and environment-variable examples are tested as negatives.
- Malformed input and unsupported encodings fail clearly.
- JSON output is versioned and contains no raw secrets by default.
- A clean scan is never described as proof that content is safe.

## Proposed rollout

1. Inspect both repositories, licenses, runtimes, and current test suites.
2. Agree on the exact finding schema and rule ownership.
3. Add shared positive and negative fixtures.
4. Implement the least invasive adapter.
5. Run both projects' tests and compare outputs.
6. Publish an integration guide with clear limits and rollback instructions.

## Open decisions

- Which project owns canonical rule definitions?
- Are both projects licensed compatibly?
- Which scanner is invoked by the other, if any?
- Should repository policy block, warn, or only report by default?
- How are rule updates versioned and reviewed?

These decisions should be made with both project owners before code is merged.
