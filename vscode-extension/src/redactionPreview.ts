import * as vscode from "vscode";
import { redactText } from "./redaction";
import { scanSettings } from "./settings";
import { WorkerScanner } from "./workerScanner";

export function registerRedactionPreview(context: vscode.ExtensionContext): void {
  const scheme = "invisiscan-preview";
  const previews = new Map<string, string>();
  const scanner = new WorkerScanner();
  let nextPreview = 0;
  context.subscriptions.push(
    scanner,
    vscode.workspace.registerTextDocumentContentProvider(scheme, {
      provideTextDocumentContent: uri => previews.get(uri.toString()) ?? ""
    }),
    vscode.workspace.onDidCloseTextDocument(document => previews.delete(document.uri.toString())),
    vscode.commands.registerCommand("invisiscan.previewRedaction", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor || editor.selection.isEmpty || editor.document.uri.scheme === scheme) {
        void vscode.window.showInformationMessage("InvisiScan: select the text you want to redact.");
        return;
      }
      const { document, selection } = editor;
      const settings = scanSettings(document.uri);
      if (document.offsetAt(selection.end) - document.offsetAt(selection.start) > settings.maxBytes) {
        void vscode.window.showWarningMessage("InvisiScan: selection exceeds the configured size limit.");
        return;
      }
      const text = document.getText(selection);
      const cancellation = new AbortController();
      try {
        const result = await vscode.window.withProgress({
          title: "InvisiScan: checking selection", location: vscode.ProgressLocation.Notification, cancellable: true
        }, async (_progress, token) => {
          const listener = token.onCancellationRequested(() => cancellation.abort());
          try {
            if (token.isCancellationRequested) cancellation.abort();
            return await scanner.scan({
              text, source: document.uri.toString(), maxBytes: settings.maxBytes, detection: settings.detection
            }, cancellation.signal);
          } finally {
            listener.dispose();
          }
        });
        if (cancellation.signal.aborted) return;
        if (!("findings" in result)) {
          void vscode.window.showWarningMessage("InvisiScan: could not complete the scan for this selection.");
          return;
        }
        if (!result.findings.length) {
          void vscode.window.showInformationMessage("InvisiScan: no matching patterns in the selection.");
          return;
        }
        const redacted = redactText(text, result.findings);
        const uri = vscode.Uri.from({ scheme, path: "/Redacted selection " + ++nextPreview + ".txt" });
        previews.set(uri.toString(), redacted);
        try {
          const preview = await vscode.workspace.openTextDocument(uri);
          await vscode.window.showTextDocument(preview, { viewColumn: vscode.ViewColumn.Beside, preview: true });
        } finally {
          previews.delete(uri.toString());
        }
        const action = "Copy Redacted Text";
        if (await vscode.window.showInformationMessage(
          "InvisiScan: review the preview for sensitive text the scanner may have missed.", action
        ) === action) {
          await vscode.env.clipboard.writeText(redacted);
          void vscode.window.showInformationMessage("InvisiScan: redacted selection copied.");
        }
      } catch {
        if (!cancellation.signal.aborted) void vscode.window.showErrorMessage("InvisiScan: could not prepare or copy the redacted selection.");
      }
    })
  );
}
