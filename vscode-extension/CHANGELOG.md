# Changelog

## 0.5.5

- Redact complete quoted credential values, including spaces, punctuation and escaped quotes.
- Recognize secret-key, signing-key, encryption-key and session-token assignments, including camelCase variants.
- Preserve exact placeholders and common environment-variable references.
- Add regression cases for the reported partial password leak and missed secret key.

## 0.5.4

- Route Ctrl+C and Cmd+C through redaction whenever the editor has focus, including current-line copy.

## 0.5.3

- Apply the redacted-copy keybinding by default unless the setting is explicitly disabled.

## 0.5.2

- Redact matched sensitive values on Ctrl+C or Cmd+C when editor text is selected, enabled by default.
- Copy clean selections unchanged, and provide a setting to restore ordinary keyboard copy.
- Keep raw text out of the clipboard on failed or unsupported protected copy requests.

## 0.5.1

- Copy redacted selections directly from the editor and copy the full preview from its toolbar.

## 0.5.0

- Added a read-only redaction preview and a copy action for selected text.

## 0.4.0

- Added Scan Workspace with cancellable progress, multi-root support, and Problems entries for closed files.
- Added incremental create, edit, and delete handling after the initial workspace scan.
- Added root and nested .gitignore support, root-relative exclusion globs, and per-rule overrides.
- Shared detection rules with the Python CLI and moved matching to a local worker thread.

## 0.3.0

- Automatically scan open text documents when opened.
- Rescan documents after edits using a short debounce.
- Keep scanning local with no Python, CLI, API key, or account setup.
- Keep manual scan commands and editor diagnostics.
- Avoid pop-up notifications during automatic scans.

## 0.2.0

- Make the VS Code extension standalone with its own local TypeScript scanner.
- Remove the runtime dependency on Python, pip, and the InvisiScan CLI.
- Add local pattern checks for common credential formats and personal information.
- Show findings as editor diagnostics with masked previews, explanations, and remediation guidance.
- Add an input-size limit and clearer scan status messages.

## 0.1.0

- Initial editor integration using the local InvisiScan CLI.
- Scan selected text from the editor context menu.
- Scan the active editor from the Command Palette.
- Display findings as editor diagnostics and in the Output panel.
