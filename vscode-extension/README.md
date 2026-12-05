# InvisiScan for Visual Studio Code

InvisiScan finds likely secrets and personal information in your editor and workspace. It runs locally after installation with no Python, separate CLI, Git executable, or account.

[Install InvisiScan from the Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=txvish.invisiscan)

## Start scanning
Select a continuous block of text in the editor and press **Ctrl+C** ( **Cmd+C** on macOS). InvisiScan checks the selection locally before writing the clipboard, replaces matching values with `[REDACTED]`, and copies unchanged text when no patterns match. With no selection, the shortcut checks the current line when VS Code line copy is enabled. Wait for the copy confirmation or status message before pasting. The source file is never changed. You can also right-click and choose **InvisiScan: Copy Redacted Text**, or preview the selection first. Turn off `invisiscan.redactOnCopy` to restore the normal shortcut.

This protects the selected-text keyboard shortcut only, not the built-in Copy menu, the terminal, other applications, or shortcuts overridden by other extensions or user keybindings. Multi-selection, oversized or failed scans do not copy raw text; check the clipboard before pasting. Detection is heuristic, and selected fragments may lack the context needed to match a rule.


- Open or edit a file to see automatic diagnostics in the **Problems** panel. The diagnostics use unsaved text while a document is open.
- Run **InvisiScan: Scan Workspace** from the Command Palette to scan files on disk across every workspace folder. The progress notification can cancel a scan.
- After the first workspace scan, new and changed files are rescanned as VS Code reports changes. Deleting a file clears its findings.
- Use **InvisiScan: Scan Active Editor**, **InvisiScan: Scan Selected Text**, and **InvisiScan: Clear Findings** for manual control. Open **View → Output → InvisiScan** for summaries.

## What it checks

Rules cover private keys, common access-token formats, bearer tokens, credential assignments, database URI passwords, email addresses, likely Indian mobile numbers, and IPv4 addresses. Findings include a location, confidence, and remediation guidance. Evidence is fully redacted.

The scanner works locally in memory. It does not upload file contents, validate credentials online, or change your files. Detection is heuristic and can miss sensitive content.

## Settings

- **invisiscan.redactOnCopy** enables editor keyboard copy protection by default.
- **invisiscan.maxInputBytes** limits per-file size and defaults to 5 MiB.
- **invisiscan.exclude** adds workspace-relative exclusion globs.
- **invisiscan.respectGitIgnore** applies root and nested .gitignore files by default.
- **invisiscan.modules** enables or disables a detection category.
- **invisiscan.rules** changes individual built-in rules by ID.

Workspace scans skip symbolic links, common build and dependency directories, and binary or invalid UTF-8 files. Incremental scans follow VS Code's filesystem watcher settings.

[Extension guide](https://github.com/txvish22/invisiscan/blob/main/docs/vscode-extension.md) · [Source code](https://github.com/txvish22/invisiscan) · [Report a bug](https://github.com/txvish22/invisiscan/issues)

MIT License.

Keyboard copy routing follows the approach used by [Patricio Marroquin’s SecretShield](https://github.com/patricio0312rev/secretshield/tree/0d37ca593ada712275f3bb06034545210647baf6). See [its MIT notice](LICENSE-SecretShield-Patricio.txt).
