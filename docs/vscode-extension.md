# Visual Studio Code integration

Install [InvisiScan](https://marketplace.visualstudio.com/items?itemName=txvish.invisiscan) to get automatic diagnostics for files as you open and edit them. The extension performs scans locally without a Python installation, Git executable, or account.

## Protected keyboard copy

Select a continuous block of text in the editor and press **Ctrl+C** ( **Cmd+C** on macOS). InvisiScan checks the selection locally before writing the clipboard, replaces matching values with `[REDACTED]`, and copies unchanged text when no patterns match. Wait for the copy confirmation or status message before pasting. The source file is never changed. You can also right-click and choose **InvisiScan: Copy Redacted Text**, or preview the selection first. Turn off `invisiscan.redactOnCopy` to restore the normal shortcut.

This protects the selected-text keyboard shortcut only, not the built-in Copy menu, copy without a selection, the terminal, other applications, or shortcuts overridden by other extensions or user keybindings. Multi-selection, oversized or failed scans do not copy raw text; check the clipboard before pasting. Detection is heuristic, and selected fragments may lack the context needed to match a rule.

## Scan a workspace

Run **InvisiScan: Scan Workspace** from the Command Palette. Each filesystem workspace folder is scanned with its own settings. Findings from open and closed files appear in the **Problems** panel. Open **View → Output → InvisiScan** for the counts of scanned, skipped, and failed files. Cancel from the progress notification. Findings reported before cancellation remain visible.

After the first workspace scan in a window, InvisiScan rescans created and changed files and clears findings for deleted files. Changes to InvisiScan settings, workspace folders, or a .gitignore file trigger a fresh pass. Very large bursts of file events can also trigger a fresh pass. VS Code's filesystem watcher exclusions affect which changes are reported to InvisiScan. Run **Scan Workspace** again for an explicit refresh.

Workspace scans read files on disk. While an editor is open, its automatic diagnostics reflect the current editor text, including unsaved changes. To explicitly scan an excluded file, run **InvisiScan: Scan Active Editor** or **InvisiScan: Scan Selected Text**. **InvisiScan: Clear Findings** clears findings for the active editor, or clears the collection when no editor is active.

## Settings

| Setting | Default | Effect |
| --- | --- | --- |
| invisiscan.redactOnCopy | true | Check selected editor text on Ctrl+C or Cmd+C. |
| invisiscan.maxInputBytes | 5242880 | Maximum UTF-8 bytes per input. |
| invisiscan.exclude | [] | Glob patterns relative to the workspace folder. Use forward slashes, for example **/fixtures/** or logs/**. |
| invisiscan.respectGitIgnore | true | Apply root and nested .gitignore patterns within each workspace folder. The same patterns apply to tracked and untracked paths. |
| invisiscan.modules | {} | Enable or disable credential, personal information, and network identifier modules by category. |
| invisiscan.rules | {} | Override enabled and severity for an individual built-in rule ID. |

This example excludes fixtures and generated files, sets a 1 MiB limit, and overrides two rules.

~~~json
{
  "invisiscan.exclude": ["**/fixtures/**", "generated/**"],
  "invisiscan.maxInputBytes": 1048576,
  "invisiscan.rules": {
    "email_address": { "enabled": false },
    "credential_assignment": { "severity": "MEDIUM" }
  }
}
~~~

Workspace discovery skips symbolic links, common dependency and build directories, and Git metadata. Disk inputs must be regular UTF-8 text files. Put folders you want scanned directly into the workspace if they use separate settings. For nested roots, the deepest workspace folder owns its files and ignore policy. Virtual filesystems without disk paths support manual editor scanning.

## Privacy and development

Matching runs in a worker thread on the extension host. Scanned text stays in memory, and diagnostics contain fully redacted evidence, explanations, remediation, and a location. The scanner never validates credentials with their providers. Patterns can flag harmless text or miss secrets.

From the vscode-extension directory, run npm ci and npm test. The build copies the shared registry into the output directory and packages the production dependencies. The Python CLI uses the same built-in rule metadata and can additionally run SecretShield in combined mode.
