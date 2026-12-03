import * as vscode from "vscode";
import { scanLocalText } from "./scanner";

const diagnosticCollectionName = "invisiscan";

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection(diagnosticCollectionName);
  const output = vscode.window.createOutputChannel("InvisiScan");
  context.subscriptions.push(diagnostics, output);

  context.subscriptions.push(
    vscode.commands.registerCommand("invisiscan.scanSelection", async () => {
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
      await scanText(editor.document, editor.document.getText(selection), "selection", diagnostics, output, editor.document.offsetAt(selection.start));
    }),
    vscode.commands.registerCommand("invisiscan.scanDocument", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        void vscode.window.showInformationMessage("InvisiScan: open a text editor first.");
        return;
      }
      await scanText(editor.document, editor.document.getText(), "document", diagnostics, output, 0);
    }),
    vscode.commands.registerCommand("invisiscan.clearDiagnostics", () => {
      diagnostics.clear();
      void vscode.window.showInformationMessage("InvisiScan findings cleared.");
    })
  );
}

async function scanText(
  document: vscode.TextDocument,
  text: string,
  scope: "selection" | "document",
  diagnostics: vscode.DiagnosticCollection,
  output: vscode.OutputChannel,
  baseOffset: number
): Promise<void> {
  const maxInputBytes = vscode.workspace.getConfiguration("invisiscan").get<number>("maxInputBytes", 5242880);
  const byteLength = Buffer.byteLength(text, "utf8");
  if (byteLength > maxInputBytes) {
    void vscode.window.showErrorMessage(`InvisiScan: input is ${byteLength} bytes; the configured limit is ${maxInputBytes} bytes.`);
    return;
  }
  if (!text.trim()) {
    void vscode.window.showInformationMessage("InvisiScan: nothing to scan.");
    return;
  }

  await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: "InvisiScan is scanning locally…", cancellable: false },
    async () => {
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
        output.clear();
        output.appendLine(`Scope: ${scope}`);
        output.appendLine("Engine: InvisiScan built-in TypeScript engine");
        output.appendLine(`Status: ${findings.length ? "findings need review" : "no known patterns found"}`);
        output.appendLine(`Findings: ${findings.length}`);
        for (const finding of findings) {
          output.appendLine(`[${finding.severity}] ${finding.rule_id} — ${finding.masked_preview}`);
        }
        output.appendLine("No findings does not prove that text is safe to share.");

        if (findings.length === 0) {
          void vscode.window.showInformationMessage("InvisiScan: no configured patterns found. This is not proof the text is safe.");
          return;
        }
        const choice = await vscode.window.showInformationMessage(
          `InvisiScan found ${findings.length} item(s) to review.`,
          "Show findings"
        );
        if (choice === "Show findings") {
          output.show(true);
          const selected = await vscode.window.showQuickPick(
            findings.map(finding => ({
              label: `$(warning) ${finding.severity}: ${finding.title}`,
              description: `${finding.rule_id} · ${finding.masked_preview}`,
              detail: finding.remediation
            })),
            { title: "InvisiScan findings", placeHolder: "Select a finding to review its suggested remediation" }
          );
          if (selected) output.appendLine(`Review: ${selected.detail}`);
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : "Unexpected local scanner error.";
        output.appendLine(message);
        void vscode.window.showErrorMessage(`InvisiScan: ${message}`);
      }
    }
  );
}

export function deactivate(): void {
  // No background services or network connections are started by this extension.
}
