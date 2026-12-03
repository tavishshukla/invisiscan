# Visual Studio Code integration

**Install InvisiScan from the Visual Studio Marketplace. It starts scanning automatically.** No Python, pip, CLI, API key, account, or configuration is required.

## Automatic scanning

- InvisiScan scans text files when they are opened.
- It rescans after edits, with a short pause while you type to avoid running on every keystroke.
- Findings appear as editor diagnostics (underlines and entries in the Problems panel).
- Open **View → Output → InvisiScan** to see scan summaries.
- The default per-document limit is 5 MiB.

You can also run **InvisiScan: Scan Active Editor** or select text and choose **InvisiScan: Scan Selected Text**. Use **InvisiScan: Clear Findings** to clear findings for the active editor.

## Privacy and architecture

- Detection runs locally inside the VS Code extension.
- File contents are not uploaded, sent to a child process, or written to temporary files.
- The extension has no network scanning dependency.
- The extension scans open text documents only. It does not crawl folders, monitor the clipboard, intercept AI requests, or modify/redact editor contents.
- The TypeScript engine includes built-in credential and personal-information pattern rules. The Python CLI remains a separate tool with its own configuration and optional SecretShield combined engine.
- Files larger than the configured size limit are skipped.

## Settings

- `invisiscan.maxInputBytes`: maximum UTF-8 input size scanned per document (default: 5 MiB).

## Development

From `vscode-extension/`:

```powershell
npm install
npm run compile
```

## Limitations

Detection is heuristic. A clean scan means only that no configured pattern matched. Findings do not prove a value is active or valid, and unknown formats may be missed. Review results before sharing text. Automatic scanning is local and does not automatically redact values.
