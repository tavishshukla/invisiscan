import * as vscode from "vscode";
import { scanLocalText } from "./scanner";

const diagnosticCollectionName = "invisiscan";
const automaticScanDelayMs = 350;

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection(diagnosticCollectionName);
  const output = vscode.window.createOutputChannel("InvisiScan");
  const pendingScans = new Map<string, ReturnType<typeof setTimeout>>();
  context.subscriptions.push(diagnostics, output);

  const clearPendingScan = (document: vscode.TextDocument): void => {
    const key = document.uri.toString();
    const timer = pendingScans.get(key);
    if (timer) clearTimeout(timer);
    pendingScans.delete(key);
  };

  const scheduleAutomaticScan = (document: vscode.TextDocument): void => {
    if (document.uri.scheme !== "file" && document.uri.scheme !== "untitled") return;
    clearPendingScan(document);
    const key = document.uri.toString();
    const timer = setTimeout(() => {
      pendingScans.delete(key);
      if (!document.isClosed) scanText(document, document.getText(), "automatic", diagnostics, output, 0);
    }, automaticScanDelayMs);
    pendingScans.set(key, timer);
  };

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(scheduleAutomaticScan),
    vscode.workspace.onDidChangeTextDocument(event => scheduleAutomaticScan(event.document)),
    vscode.workspace.onDidCloseTextDocument(document => {
      clearPendingScan(document);
      diagnostics.delete(document.uri);
    }),
    { dispose: () => { for (const timer of pendingScans.values()) clearTimeout(timer); pendingScans.clear(); } },

    vscode.commands.registerCommand("invisiscan.scanSelection", () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        void vscode.window.showInformationMessage("InvisiScan: open a text editor first.");
        return;
      }
      const selection = editor.selection;
      if (selection.isEmpty) {
        void vscode.window.showInformationMessage("InvisiScan: select the text you want to inspect.");
        return;
      }
      scanText(editor.document, editor.document.getText(selection), "selection", diagnostics, output, editor.document.offsetAt(selection.start));
    }),
    vscode.commands.registerCommand("invisiscan.scanDocument", () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        void vscode.window.showInformationMessage("InvisiScan: open a text editor first.");
        return;
      }
      scanText(editor.document, editor.document.getText(), "document", diagnostics, output, 0);
    }),
    vscode.commands.registerCommand("invisiscan.clearDiagnostics", () => {
      const editor = vscode.window.activeTextEditor;
      if (editor) diagnostics.delete(editor.document.uri);
      else diagnostics.clear();
      void vscode.window.showInformationMessage("InvisiScan findings cleared.");
    })
  );

  // Scan editors that were already open when the extension activates.
  for (const document of vscode.workspace.textDocuments) scheduleAutomaticScan(document);
}

function scanText(
  document: vscode.TextDocument,
  text: string,
  scope: "selection" | "document" | "automatic",
  diagnostics: vscode.DiagnosticCollection,
  output: vscode.OutputChannel,
  baseOffset: number
): void {
  const isAutomatic = scope === "automatic";
  const maxInputBytes = vscode.workspace.getConfiguration("invisiscan").get<number>("maxInputBytes", 5242880);
  const byteLength = Buffer.byteLength(text, "utf8");
  if (byteLength > maxInputBytes) {
    diagnostics.delete(document.uri);
    output.appendLine(`Skipped ${document.uri.fsPath || document.uri.toString()}: ${byteLength} bytes exceeds the ${maxInputBytes}-byte limit.`);
    if (!isAutomatic) void vscode.window.showErrorMessage(`InvisiScan: input is ${byteLength} bytes; the configured limit is ${maxInputBytes} bytes.`);
    return;
  }
  if (!text.trim()) {
    diagnostics.delete(document.uri);
    return;
  }

  try {
    const findings = scanLocalText(text);
    const items: vscode.Diagnostic[] = findings.map(finding => {
      const start = Math.max(0, Math.min(finding.start, text.length));
      const end = Math.max(start, Math.min(finding.end, text.length));
      const severity = finding.severity === "HIGH"
        ? vscode.DiagnosticSeverity.Error
        : finding.severity === "MEDIUM"
          ? vscode.DiagnosticSeverity.Warning
          : vscode.DiagnosticSeverity.Information;
      const diagnostic = new vscode.Diagnostic(
        new vscode.Range(document.positionAt(baseOffset + start), document.positionAt(baseOffset + end)),
        `${finding.title}: ${finding.masked_preview}. ${finding.explanation}`,
        severity
      );
      diagnostic.source = "InvisiScan";
      diagnostic.code = finding.rule_id;
      return diagnostic;
    });

    diagnostics.set(document.uri, items);
    output.appendLine(`[${scope}] ${document.uri.fsPath || document.uri.toString()}: ${findings.length} finding(s)`);
    for (const finding of findings) {
      output.appendLine(`[${finding.severity}] ${finding.rule_id} — ${finding.masked_preview}`);
    }
    if (findings.length === 0) output.appendLine("No configured patterns found. This is not proof the text is safe.");

    if (!isAutomatic && findings.length === 0) {
      void vscode.window.showInformationMessage("InvisiScan: no configured patterns found. This is not proof the text is safe.");
    } else if (!isAutomatic && findings.length > 0) {
      void vscode.window.showInformationMessage(`InvisiScan found ${findings.length} item(s). Review the editor diagnostics and InvisiScan Output.`);
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unexpected local scanner error.";
    output.appendLine(message);
    if (!isAutomatic) void vscode.window.showErrorMessage(`InvisiScan: ${message}`);
  }
}

export function deactivate(): void {
  // No background services or network connections are started by this extension.
}
