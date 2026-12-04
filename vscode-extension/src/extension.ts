import * as vscode from "vscode";
import { toDiagnostics } from "./diagnostics";
import { registerRedactionPreview } from "./redactionPreview";
import { scanSettings } from "./settings";
import { WorkerScanner } from "./workerScanner";
import { WorkspaceScan } from "./workspaceScan";

const automaticScanDelayMs = 350;

export function activate(context: vscode.ExtensionContext): void {
  registerRedactionPreview(context);
  const diagnostics = vscode.languages.createDiagnosticCollection("invisiscan");
  const output = vscode.window.createOutputChannel("InvisiScan");
  const scanner = new WorkerScanner();
  const editorResults = new Set<string>();
  const pending = new Map<string, { controller: AbortController; timer?: ReturnType<typeof setTimeout> }>();
  const workspace = new WorkspaceScan(output, (uri, findings) => {
    if (!editorResults.has(uri.toString())) diagnostics.set(uri, findings.length ? findings : undefined);
  }, () => {
    for (const document of vscode.workspace.textDocuments) schedule(document);
  });

  const cancel = (key: string): void => {
    const scan = pending.get(key);
    if (!scan) return;
    clearTimeout(scan.timer);
    scan.controller.abort();
    pending.delete(key);
  };

  const start = (document: vscode.TextDocument, automatic: boolean, selection?: vscode.Selection): void => {
    if (document.isClosed) return;
    if (automatic && !["file", "untitled", "vscode-remote"].includes(document.uri.scheme)) return;
    const key = document.uri.toString();
    cancel(key);
    const controller = new AbortController();
    const { signal } = controller;
    const job: { controller: AbortController; timer?: ReturnType<typeof setTimeout> } = { controller };
    pending.set(key, job);
    const run = async () => {
      const publish = (findings: vscode.Diagnostic[]) => {
        editorResults.add(key);
        diagnostics.set(document.uri, findings.length ? findings : undefined);
      };
      try {
        if (automatic && !await workspace.allowsAutomaticScan(document.uri, signal)) {
          signal.throwIfAborted();
          publish([]);
          return;
        }

        signal.throwIfAborted();
        const version = document.version;
        const settings = scanSettings(document.uri);
        const first = selection?.start ?? new vscode.Position(0, 0);
        const last = selection?.end ?? document.lineAt(document.lineCount - 1).range.end;
        const minimumBytes = document.offsetAt(last) - document.offsetAt(first);
        const result = minimumBytes > settings.maxBytes
          ? { skipped: true } as const
          : await scanner.scan({
            text: document.getText(selection),
            source: key,
            maxBytes: settings.maxBytes,
            detection: settings.detection
          }, signal);
        if (signal.aborted || document.isClosed || version !== document.version) return;

        const findings = "findings" in result ? result.findings : [];
        publish(toDiagnostics(findings, first));
        if (automatic) return;

        if ("failed" in result) {
          output.appendLine("Editor scan incomplete. The scanner could not finish checking this input.");
          void vscode.window.showErrorMessage("InvisiScan: editor scan incomplete. See InvisiScan Output.");
        } else if ("skipped" in result) {
          void vscode.window.showInformationMessage("InvisiScan: skipped binary input or input above the configured size limit.");
        } else {
          output.appendLine("Editor scan complete. " + findings.length + " findings.");
          for (const finding of findings) output.appendLine("[" + finding.severity + "] " + finding.rule_id + " " + finding.masked_preview);
          void vscode.window.showInformationMessage(findings.length
            ? "InvisiScan found " + findings.length + " items. Review the Problems panel."
            : "InvisiScan: no configured patterns found.");
        }
      } catch {
        if (!signal.aborted) {
          publish([]);
          output.appendLine("Editor scan failed.");
          if (!automatic) void vscode.window.showErrorMessage("InvisiScan: editor scan failed. See InvisiScan Output.");
        }
      } finally {
        if (pending.get(key) === job) pending.delete(key);
      }
    };
    if (automatic) job.timer = setTimeout(() => void run(), automaticScanDelayMs);
    else void run();
  };

  const schedule = (document: vscode.TextDocument): void => start(document, true);
  context.subscriptions.push(
    diagnostics, output, scanner, workspace,
    { dispose: () => { for (const key of pending.keys()) cancel(key); } },
    vscode.workspace.onDidOpenTextDocument(schedule),
    vscode.workspace.onDidChangeTextDocument(event => {
      if (event.contentChanges.length) schedule(event.document);
    }),
    vscode.workspace.onDidSaveTextDocument(schedule),
    vscode.workspace.onDidCloseTextDocument(document => {
      const key = document.uri.toString();
      cancel(key);
      editorResults.delete(key);
      const findings = workspace.get(document.uri);
      diagnostics.set(document.uri, findings.length ? findings : undefined);
    }),
    vscode.workspace.onDidChangeConfiguration(event => {
      if (!event.affectsConfiguration("invisiscan")) return;
      workspace.refresh();
      for (const document of vscode.workspace.textDocuments) schedule(document);
    }),
    vscode.workspace.onDidChangeWorkspaceFolders(() => {
      workspace.updateWatchers();
      workspace.refresh();
      for (const document of vscode.workspace.textDocuments) schedule(document);
    }),
    vscode.commands.registerCommand("invisiscan.scanWorkspace", () => workspace.scanWorkspace()),
    vscode.commands.registerCommand("invisiscan.scanSelection", () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor || editor.selection.isEmpty) {
        void vscode.window.showInformationMessage("InvisiScan: select the text you want to inspect.");
        return;
      }
      start(editor.document, false, editor.selection);
    }),
    vscode.commands.registerCommand("invisiscan.scanDocument", () => {
      const editor = vscode.window.activeTextEditor;
      if (editor) start(editor.document, false);
      else void vscode.window.showInformationMessage("InvisiScan: open a text editor first.");
    }),
    vscode.commands.registerCommand("invisiscan.clearDiagnostics", () => {
      const uri = vscode.window.activeTextEditor?.document.uri;
      workspace.clear(uri);
      if (uri) {
        cancel(uri.toString());
        editorResults.delete(uri.toString());
        diagnostics.delete(uri);
      } else {
        for (const key of pending.keys()) cancel(key);
        editorResults.clear();
        diagnostics.clear();
      }
      void vscode.window.showInformationMessage("InvisiScan findings cleared.");
    })
  );

  for (const document of vscode.workspace.textDocuments) schedule(document);
}
