import { isAbsolute, posix, relative, sep } from "node:path";
import * as vscode from "vscode";
import { toDiagnostics } from "./diagnostics";
import { scanSettings } from "./settings";
import { WorkerScanner } from "./workerScanner";
import { readFileInput, WorkspaceFiles } from "./workspaceFiles";

interface Root {
  folder: vscode.WorkspaceFolder;
  files: WorkspaceFiles;
  settings: ReturnType<typeof scanSettings>;
}

interface Summary {
  scanned: number;
  skipped: number;
  failed: number;
  findings: number;
}

function isInside(root: vscode.Uri, file: vscode.Uri): boolean {
  if (root.scheme !== file.scheme || root.authority !== file.authority) return false;
  const path = relative(root.fsPath, file.fsPath);
  return path !== ".." && !path.startsWith(".." + sep) && !isAbsolute(path);
}

function affected(uri: vscode.Uri, targets: Set<string>): boolean {
  let path = uri.path;
  for (;;) {
    if (targets.has(uri.with({ path }).toString())) return true;
    const parent = posix.dirname(path);
    if (path === parent) return false;
    path = parent;
  }
}

export class WorkspaceScan {
  private readonly scanner = new WorkerScanner();
  private readonly results = new Map<string, { uri: vscode.Uri; diagnostics: vscode.Diagnostic[] }>();
  private readonly pending = new Map<string, vscode.Uri>();
  private watchers: vscode.FileSystemWatcher[] = [];
  private enabled = false;
  private disposed = false;
  private refreshAll = false;
  private active?: AbortController;
  private current: Promise<void> = Promise.resolve();
  private timer?: ReturnType<typeof setTimeout>;

  constructor(private readonly output: vscode.OutputChannel,
              private readonly onChange: (uri: vscode.Uri, diagnostics: vscode.Diagnostic[]) => void,
              private readonly onIgnoreChange: () => void) {}

  private folders(): readonly vscode.WorkspaceFolder[] {
    return (vscode.workspace.workspaceFolders ?? []).filter(({ uri }) =>
      uri.scheme === "file" || uri.scheme === "vscode-remote");
  }

  private roots(): Root[] {
    const folders = this.folders();
    return folders.map(folder => {
      const settings = scanSettings(folder.uri);
      const nested = folders.filter(other => other !== folder && isInside(folder.uri, other.uri));
      return { folder, settings, files: new WorkspaceFiles(folder.uri.fsPath, settings.excludes,
        settings.respectGitIgnore, nested.map(other => other.uri.fsPath)) };
    });
  }

  get(uri: vscode.Uri): vscode.Diagnostic[] {
    return this.results.get(uri.toString())?.diagnostics ?? [];
  }

  clear(uri?: vscode.Uri): void {
    if (uri) {
      this.results.delete(uri.toString());
      return;
    }
    this.active?.abort();
    this.pending.clear();
    this.refreshAll = false;
    this.results.clear();
  }

  private publish(uri: vscode.Uri, diagnostics: vscode.Diagnostic[]): void {
    const key = uri.toString();
    if (diagnostics.length) this.results.set(key, { uri, diagnostics });
    else this.results.delete(key);
    this.onChange(uri, diagnostics);
  }

  async allowsAutomaticScan(uri: vscode.Uri, signal: AbortSignal): Promise<boolean> {
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (!folder || !this.folders().some(root => root.uri.toString() === folder.uri.toString())) return true;
    const settings = scanSettings(folder.uri);
    const files = new WorkspaceFiles(folder.uri.fsPath, settings.excludes, settings.respectGitIgnore);
    for await (const _ of files.files(uri.fsPath, signal, () => {})) return true;
    return false;
  }

  scanWorkspace(): Thenable<void> | void {
    if (this.folders().length === 0) {
      void vscode.window.showInformationMessage("InvisiScan: open a filesystem workspace first.");
      return;
    }
    if (!this.enabled) {
      this.enabled = true;
      this.updateWatchers();
    }
    return vscode.window.withProgress({
      location: vscode.ProgressLocation.Notification, title: "InvisiScan workspace scan", cancellable: true
    }, (progress, token) => {
      this.active?.abort();
      const run = new AbortController();
      this.active = run;
      const subscription = token.onCancellationRequested(() => run.abort());
      if (token.isCancellationRequested) run.abort();
      this.refreshAll = false;
      this.pending.clear();
      return this.queue(run, undefined, message => progress.report({ message }), true)
        .finally(() => subscription.dispose());
    });
  }

  updateWatchers(): void {
    for (const watcher of this.watchers) watcher.dispose();
    this.watchers = [];
    if (!this.enabled || this.disposed) return;
    for (const folder of this.folders()) {
      const watcher = vscode.workspace.createFileSystemWatcher(new vscode.RelativePattern(folder, "**/*"));
      watcher.onDidCreate(uri => this.schedule(uri));
      watcher.onDidChange(uri => this.schedule(uri));
      watcher.onDidDelete(uri => this.schedule(uri));
      this.watchers.push(watcher);
    }
  }

  refresh(): void {
    if (!this.enabled || this.disposed) return;
    this.refreshAll = true;
    this.pending.clear();
    this.schedule();
  }

  private schedule(uri?: vscode.Uri): void {
    if (this.disposed) return;
    if (uri?.path.endsWith("/.gitignore")) this.onIgnoreChange();
    if (uri?.path.endsWith("/.gitignore") || this.pending.size >= 2048) {
      this.refreshAll = true;
      this.pending.clear();
    } else if (uri && !this.refreshAll) {
      this.pending.set(uri.toString(), uri);
    }
    if (this.active || this.timer || (!this.refreshAll && !this.pending.size)) return;
    this.timer = setTimeout(() => {
      this.timer = undefined;
      if (this.active || this.disposed || (!this.refreshAll && !this.pending.size)) return;
      const targets = this.refreshAll ? undefined : [...this.pending.values()];
      this.refreshAll = false;
      this.pending.clear();
      const run = new AbortController();
      this.active = run;
      void this.queue(run, targets);
    }, 350);
  }

  private queue(run: AbortController, targets?: vscode.Uri[], progress?: (message: string) => void, manual = false): Promise<void> {
    this.current = this.current.then(async () => {
      if (!run.signal.aborted) await this.scan(run.signal, targets, progress, manual);
    }).catch(() => {
      if (!run.signal.aborted) {
        this.output.appendLine("Workspace scan failed.");
        if (manual) void vscode.window.showErrorMessage("InvisiScan workspace scan failed. See InvisiScan Output.");
      }
    }).finally(() => {
      if (this.active === run) this.active = undefined;
      this.schedule();
    });
    return this.current;
  }

  private async scan(signal: AbortSignal, targets?: vscode.Uri[], progress?: (message: string) => void, manual = false): Promise<void> {
    const summary: Summary = { scanned: 0, skipped: 0, failed: 0, findings: 0 };
    const roots = this.roots().sort((a, b) => b.folder.uri.path.length - a.folder.uri.path.length);
    const stale = new Set(this.results.keys());
    const targetKeys = new Set(targets?.map(target => target.toString()));
    let nextReport = 0;

    const scanFrom = async (root: Root, uri: vscode.Uri) => {
      const onError = () => { summary.failed++; };
      for await (const path of root.files.files(uri.fsPath, signal, onError)) {
        const name = relative(root.folder.uri.fsPath, path);
        const file = vscode.Uri.joinPath(root.folder.uri, ...name.split(sep));
        const key = file.toString();
        if (targets && visited.has(key)) continue;
        if (targets) visited.add(key);
        stale.delete(key);
        const input = await readFileInput(path, root.settings.maxBytes, signal);
        const result = "text" in input
          ? await this.scanner.scan({ text: input.text, source: key, maxBytes: root.settings.maxBytes, detection: root.settings.detection }, signal)
          : input;
        signal.throwIfAborted();
        if ("findings" in result) {
          summary.scanned++;
          summary.findings += result.findings.length;
          this.publish(file, toDiagnostics(result.findings));
        } else {
          if ("failed" in result) summary.failed++;
          else summary.skipped++;
          this.publish(file, []);
        }
        if (progress && Date.now() >= nextReport) {
          progress(summary.scanned + " scanned, " + summary.findings + " findings");
          nextReport = Date.now() + 250;
        }
      }
    };

    const visited = new Set<string>();
    try {
      if (!targets) {
        progress?.("Finding workspace files…");
        for (const root of roots) await scanFrom(root, root.folder.uri);
      } else {
        for (const target of targets) {
          const root = roots.find(candidate => isInside(candidate.folder.uri, target));
          if (root) await scanFrom(root, target);
        }
      }
      signal.throwIfAborted();
      for (const key of stale) {
        const item = this.results.get(key);
        if (item && (!targets || affected(item.uri, targetKeys))) this.publish(item.uri, []);
      }
    } catch (error) {
      if (!signal.aborted) throw error;
    }
    const label = signal.aborted ? "Workspace scan cancelled" : summary.failed > 0 ? "Workspace scan incomplete" :
      targets ? "Workspace changes scanned" : "Workspace scan complete";
    const report = label + ". " + summary.scanned + " files scanned, " + summary.skipped + " skipped, " +
      summary.failed + " failed, " + summary.findings + " findings.";
    if (manual || summary.scanned || summary.skipped || summary.failed) this.output.appendLine(report);
    if (manual && !signal.aborted) void vscode.window.showInformationMessage("InvisiScan: " + report);
  }

  dispose(): void {
    this.disposed = true;
    for (const watcher of this.watchers) watcher.dispose();
    clearTimeout(this.timer);
    this.clear();
    this.scanner.dispose();
  }
}
