# Changelog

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
