# InvisiScan for Visual Studio Code

InvisiScan finds likely secrets and personal information in your editor and workspace. It runs locally after installation with no Python, separate CLI, Git executable, or account.

[Install InvisiScan from the Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=txvish.invisiscan)

## Start scanning
Select text, right-click, and choose **InvisiScan: Copy Redacted Text**, then paste normally. To inspect the result first, choose **InvisiScan: Preview Redacted Selection** and use the preview’s copy button. Standard Copy on the source editor still copies its original text.


- Open or edit a file to see automatic diagnostics in the **Problems** panel. The diagnostics use unsaved text while a document is open.
- Run **InvisiScan: Scan Workspace** from the Command Palette to scan files on disk across every workspace folder. The progress notification can cancel a scan.
- After the first workspace scan, new and changed files are rescanned as VS Code reports changes. Deleting a file clears its findings.
- Use **InvisiScan: Scan Active Editor**, **InvisiScan: Scan Selected Text**, and **InvisiScan: Clear Findings** for manual control. Open **View → Output → InvisiScan** for summaries.

## What it checks

Rules cover private keys, common access-token formats, bearer tokens, credential assignments, database URI passwords, email addresses, likely Indian mobile numbers, and IPv4 addresses. Findings include a location, confidence, and remediation guidance. Evidence is fully redacted.

The scanner works locally in memory. It does not upload file contents, validate credentials online, or change your files. Detection is heuristic and can miss sensitive content.

## Settings

- **invisiscan.maxInputBytes** limits per-file size and defaults to 5 MiB.
- **invisiscan.exclude** adds workspace-relative exclusion globs.
- **invisiscan.respectGitIgnore** applies root and nested .gitignore files by default.
- **invisiscan.modules** enables or disables a detection category.
- **invisiscan.rules** changes individual built-in rules by ID.

Workspace scans skip symbolic links, common build and dependency directories, and binary or invalid UTF-8 files. Incremental scans follow VS Code's filesystem watcher settings.

[Extension guide](https://github.com/tavishshukla/invisiscan/blob/main/docs/vscode-extension.md) · [Source code](https://github.com/tavishshukla/invisiscan) · [Report a bug](https://github.com/tavishshukla/invisiscan/issues)

MIT License.
