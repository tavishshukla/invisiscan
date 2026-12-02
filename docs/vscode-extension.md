# Visual Studio Code integration

PromptFence includes an initial VS Code extension in `vscode-extension/`.

The extension is deliberately a thin editor client. It sends selected text or the active editor buffer to the local PromptFence CLI through stdin and consumes the CLI's JSON report. Detection, configuration validation, and redaction logic remain in the Python package.

## Privacy boundary

- No remote requests are made by the extension.
- No source text is written to temporary files by the extension.
- The CLI is started without a shell and receives content through stdin.
- Findings display masked previews, rule IDs, severity, and remediation guidance.
- The extension does not modify editor contents, monitor the clipboard, or intercept AI-provider traffic.

## Current scope

Version 0.1 supports explicit scans of a selection or the active editor. It does not yet scan on save, inspect Git diffs, or provide automatic redaction. The CLI remains separately installable and usable without VS Code.

See [the extension README](../vscode-extension/README.md) for installation and development.
