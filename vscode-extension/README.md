# PromptFence for Visual Studio Code

Scan selected text or the active editor with the local PromptFence CLI. Findings appear as editor diagnostics and in the PromptFence Output channel.

## Requirements

- Visual Studio Code 1.85 or newer.
- Python 3.10 or newer.
- PromptFence installed and available on PATH.

Install PromptFence from the repository root:

```powershell
py -m pip install -e .
```

## Use it

- Select text, right-click, and choose **PromptFence: Scan Selected Text**.
- Or open the Command Palette and run **PromptFence: Scan Active Editor**.
- Findings appear as editor diagnostics. Open **View → Output → PromptFence** for the scan summary.
- Run **PromptFence: Clear Findings** to clear diagnostics.

The extension sends the selected text or editor buffer to the local PromptFence process through standard input. It does not upload content, call a remote service, change the document, or write a redacted copy.

## Settings

- `promptfence.executable`: CLI command or full path (default: `promptfence`).
- `promptfence.engine`: `promptfence` (default) or `combined` (requires optional SecretShield installation).
- `promptfence.configPath`: optional PromptFence JSON configuration path.
- `promptfence.maxInputBytes`: maximum UTF-8 input size (default: 5 MiB).

## Development

```powershell
npm install
npm run compile
```

Open this folder in VS Code and press F5 to launch the Extension Development Host.

## Important limitations

Detection is heuristic. A clean scan means only that no configured pattern matched. Findings are not proof that a value is active or valid. Review every result before sharing text. This first extension version scans the current editor buffer or selection only; it does not watch clipboard activity, scan automatically in the background, or intercept AI requests.
