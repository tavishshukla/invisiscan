# Visual Studio Code integration

InvisiScan includes an initial VS Code extension in `vscode-extension/`.

The extension is a thin editor client. It sends selected text or the active editor buffer to the local InvisiScan CLI through standard input and consumes the CLI's JSON report. Detection, configuration validation, and redaction remain in the Python package.

## Privacy boundary

- No remote requests are made by the extension.
- Source text is not written to temporary files by the extension.
- The CLI is started without a shell and receives content through stdin.
- Findings display masked previews, rule IDs, severity, and remediation guidance.
- The extension does not modify editor contents, monitor the clipboard, or intercept AI-provider traffic.

## Use it

Install InvisiScan from the repository root:

```powershell
py -m pip install -e .
```

Open `vscode-extension/` in VS Code and press F5 to launch the Extension Development Host.

- Select text, right-click, and choose **InvisiScan: Scan Selected Text**.
- Or open the Command Palette and run **InvisiScan: Scan Active Editor**.
- Findings appear as editor diagnostics. Open **View → Output → InvisiScan** for the scan summary.
- Run **InvisiScan: Clear Findings** to clear diagnostics.

## Settings

- `invisiscan.executable`: CLI command or full path (default: `invisiscan`).
- `invisiscan.engine`: `invisiscan` (default) or `combined` (requires the optional SecretShield dependency).
- `invisiscan.configPath`: optional InvisiScan JSON configuration path.
- `invisiscan.maxInputBytes`: maximum UTF-8 input size (default: 5 MiB).

## Development

```powershell
npm install
npm run compile
```

## Limitations

Detection is heuristic. A clean scan means only that no configured pattern matched. Findings do not prove a value is active or valid. Review results before sharing text. This initial extension scans the current selection or editor only; it does not watch clipboard activity, scan automatically in the background, intercept AI requests, or automatically redact editor contents.

The extension is not yet published to the VS Code Marketplace.
