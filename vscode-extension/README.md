# InvisiScan for Visual Studio Code

Scan selected text or the active editor for likely secrets and personal information, directly inside VS Code.

**Install:** Search for **InvisiScan** in the VS Code Extensions view, or [open it in the Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=txvish.invisiscan).

## Use it

- Select text, right-click, and choose **InvisiScan: Scan Selected Text**.
- Or open the Command Palette and run **InvisiScan: Scan Active Editor**.
- Findings appear as editor diagnostics. Open **View → Output → InvisiScan** for the scan summary.
- Run **InvisiScan: Clear Findings** to clear diagnostics.

No Python, pip, separate CLI installation, or API key is required.

## What it checks

The built-in TypeScript scanner looks for common patterns such as:

- Private-key markers and blocks
- GitHub, GitLab, AWS, AI-service, Google, Slack, Stripe, and npm token formats
- JWT-like strings and bearer tokens
- Passwords and secrets in assignments or database connection strings
- Email addresses, likely Indian mobile numbers, and IPv4 addresses

A match is a heuristic signal, not proof that a value is valid or active. Some legitimate text may be flagged, and unknown secret formats may be missed.

## Privacy

- Scanning runs locally inside the VS Code extension.
- Selected text and editor contents are not uploaded to a remote service.
- The extension does not monitor the clipboard, intercept AI requests, or scan files automatically in the background.
- Scanning does not modify the document or automatically redact content.

Review every finding and the text you plan to share. A clean scan does not guarantee that content is safe.

## Settings

- `invisiscan.maxInputBytes`: maximum UTF-8 input size scanned (default: 5 MiB).

## Development

From `vscode-extension/`:

```powershell
npm install
npm run compile
```

Open the repository in VS Code and press F5 to launch the Extension Development Host.

## Project

- [Source code](https://github.com/tavishshukla/invisiscan)
- [Report a bug](https://github.com/tavishshukla/invisiscan/issues)
- [Extension guide](../docs/vscode-extension.md)
- [Changelog](./CHANGELOG.md)

InvisiScan is licensed under the MIT License.
