import * as vscode from "vscode";
import { spawn } from "node:child_process";

type Finding = {
  rule_id: string;
  title: string;
  severity: "HIGH" | "MEDIUM" | "LOW" | string;
  explanation: string;
  start: number;
  end: number;
  masked_preview: string;
  line?: number | null;
  column?: number | null;
  remediation?: string;
};

type ScanReport = {
  status: string;
  summary?: { total_findings?: number; by_severity?: Record<string, number> };
  findings?: Finding[];
  disclaimer?: string;
};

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
  const config = vscode.workspace.getConfiguration("invisiscan");
  const executable = config.get<string>("executable", "invisiscan");
  const engine = config.get<string>("engine", "invisiscan");
  const configPath = config.get<string>("configPath", "").trim();
  const maxInputBytes = config.get<number>("maxInputBytes", 5242880);
  const byteLength = Buffer.byteLength(text, "utf8");

  if (byteLength > maxInputBytes) {
    void vscode.window.showErrorMessage(
      `InvisiScan: input is ${byteLength} bytes; the configured limit is ${maxInputBytes} bytes.`
    );
    return;
  }
  if (text.trim().length === 0) {
    void vscode.window.showInformationMessage("InvisiScan: nothing to scan.");
    return;
  }

  const args = ["scan", "-", "--json", "--engine", engine];
  if (configPath) args.push("--config", configPath);

  await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: "InvisiScan is scanning locally…", cancellable: false },
    async () => {
      const result = await runScanner(executable, args, text);
      if (result.error) {
        output.appendLine(result.error);
        void vscode.window.showErrorMessage(result.error);
        return;
      }

      let report: ScanReport;
      try {
        report = JSON.parse(result.stdout) as ScanReport;
      } catch {
        const message = result.stderr || "InvisiScan returned an unreadable report. Check that the CLI is installed and up to date.";
        output.appendLine(message);
        void vscode.window.showErrorMessage(message);
        return;
      }

      if (result.code !== 0 && report.status !== "incomplete") {
        const message = result.stderr || `InvisiScan exited with code ${result.code}.`;
        output.appendLine(message);
        void vscode.window.showErrorMessage(message);
        return;
      }

      const findings = Array.isArray(report.findings) ? report.findings : [];
      const items: vscode.Diagnostic[] = findings.map((finding) => {
        const start = Math.max(0, Math.min(finding.start, text.length));
        const end = Math.max(start, Math.min(finding.end, text.length));
        const range = rangeForInput(document, start, end, baseOffset);
        const severity = finding.severity === "HIGH"
          ? vscode.DiagnosticSeverity.Error
          : finding.severity === "MEDIUM"
            ? vscode.DiagnosticSeverity.Warning
            : vscode.DiagnosticSeverity.Information;
        const diagnostic = new vscode.Diagnostic(
          range,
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
      output.appendLine(`Status: ${report.status}`);
      output.appendLine(`Findings: ${findings.length}`);
      for (const finding of findings) {
        output.appendLine(`[${finding.severity}] ${finding.rule_id} — ${finding.masked_preview}`);
      }
      output.appendLine(report.disclaimer ?? "No findings does not prove that text is safe to share.");

      if (findings.length === 0) {
        void vscode.window.showInformationMessage(
          report.status === "incomplete"
            ? "InvisiScan: scan incomplete. Check the Output panel."
            : "InvisiScan: no configured patterns found. This is not proof the text is safe."
        );
        return;
      }

      const choice = await vscode.window.showInformationMessage(
        `InvisiScan found ${findings.length} item(s) to review.`,
        "Show findings"
      );
      if (choice === "Show findings") {
        output.show(true);
        const selected = await vscode.window.showQuickPick(
          findings.map((finding) => ({
            label: `$(warning) ${finding.severity}: ${finding.title}`,
            description: `${finding.rule_id} · ${finding.masked_preview}`,
            detail: finding.remediation ?? finding.explanation
          })),
          { title: "InvisiScan findings", placeHolder: "Select a finding to review its suggested remediation" }
        );
        if (selected) output.appendLine(`Review: ${selected.detail}`);
      }
    }
  );
}

function rangeForInput(
  document: vscode.TextDocument,
  start: number,
  end: number,
  baseOffset: number
): vscode.Range {
  return new vscode.Range(
    document.positionAt(baseOffset + start),
    document.positionAt(baseOffset + end)
  );
}

function runScanner(
  executable: string,
  args: string[],
  input: string
): Promise<{ stdout: string; stderr: string; code: number | null; error?: string }> {
  return new Promise((resolve) => {
    const child = spawn(executable, args, { shell: false, windowsHide: true });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const maxOutput = 8 * 1024 * 1024;

    const finish = (value: { stdout: string; stderr: string; code: number | null; error?: string }) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    child.on("error", (error) => {
      finish({
        stdout,
        stderr,
        code: null,
        error: `Could not start InvisiScan CLI (${executable}). Install InvisiScan with 'py -m pip install -e .' and check invisiscan.executable. ${error.message}`
      });
    });
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
      if (stdout.length > maxOutput) {
        child.kill();
        finish({ stdout: "", stderr: "InvisiScan output exceeded the 8 MiB safety limit.", code: null, error: "InvisiScan output was too large." });
      }
    });
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
      if (stderr.length > 64 * 1024) stderr = stderr.slice(-64 * 1024);
    });
    child.on("close", (code) => finish({ stdout, stderr, code }));
    child.stdin.on("error", () => undefined);
    child.stdin.end(input, "utf8");
  });
}

export function deactivate(): void {
  // No background services or network connections are started by this extension.
}
