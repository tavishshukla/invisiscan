# Visual Studio Code integration

The InvisiScan VS Code extension includes its own TypeScript detection engine. **Install the extension and scan — Python, pip, and the separate InvisiScan CLI are not required.**

## Use it

- Select text, right-click, and choose **InvisiScan: Scan Selected Text**.
- Or open the Command Palette and run **InvisiScan: Scan Active Editor**.
- Findings appear as editor diagnostics. Open **View → Output → InvisiScan** for the scan summary.
- Run **InvisiScan: Clear Findings** to clear diagnostics.

The extension scans the selected text or active editor only when you invoke a command. It does not automatically watch files, monitor the clipboard, intercept AI requests, or modify editor contents.

## Privacy and architecture

- Detection runs locally inside the VS Code extension.
- Scanned text is not sent to a child process, written to temporary files, or uploaded.
- The extension has no network scanning dependency.
- The TypeScript engine covers the built-in credential and personal-information pattern rules. The Python CLI remains a separate tool and continues to support its own configuration and optional SecretShield combined engine.
- The extension does not currently load Python scanner configuration files or run the optional SecretShield engine.

## Settings

- `invisiscan.maxInputBytes`: maximum UTF-8 input size (default: 5 MiB).

## Development

From `vscode-extension/`:

```powershell
npm install
npm run compile
```

## Limitations

Detection is heuristic. A clean scan means only that no configured pattern matched. Findings do not prove a value is active or valid. Review results before sharing text. This extension currently scans the current selection or editor only; it does not scan automatically in the background or automatically redact editor contents.
