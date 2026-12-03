# InvisiScan for Visual Studio Code

**Install once. InvisiScan automatically checks your open files for likely secrets and personal information as you work.**

[Install InvisiScan from the Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=txvish.invisiscan)

## No setup required

1. Install the extension.
2. Open or edit a file.
3. InvisiScan scans locally and shows findings as editor diagnostics and in the Problems panel.

No Python, pip, separate CLI, API key, account, or configuration is required.

## What it checks

The built-in TypeScript scanner looks for common patterns such as:

- Private-key markers and blocks
- GitHub, GitLab, AWS, AI-service, Google, Slack, Stripe, and npm token formats
- JWT-like strings and bearer tokens
- Passwords and secrets in assignments or database connection strings
- Email addresses, likely Indian mobile numbers, and IPv4 addresses

## More controls

- Run **InvisiScan: Scan Active Editor** from the Command Palette.
- Select text, right-click, and choose **InvisiScan: Scan Selected Text**.
- Run **InvisiScan: Clear Findings** to clear findings for the active editor.
- Open **View → Output → InvisiScan** for scan summaries.

## Privacy

- Scanning runs locally inside VS Code.
- File contents are not uploaded or sent to a remote service.
- The extension scans open text documents only; it does not crawl folders, monitor the clipboard, or intercept AI requests.
- It does not modify or automatically redact your files.
- Documents larger than the configured 5 MiB default limit are skipped.

## Important

Detection is heuristic. Some harmless strings may be flagged, and unknown secret formats may be missed. A clean scan is not proof that content is safe to share. Review every finding.

## Project

- [Source code](https://github.com/tavishshukla/invisiscan)
- [Report a bug](https://github.com/tavishshukla/invisiscan/issues)
- [Extension guide](../docs/vscode-extension.md)
- [Changelog](./CHANGELOG.md)

MIT License.
