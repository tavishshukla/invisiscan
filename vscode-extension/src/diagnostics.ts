import * as vscode from "vscode";
import type { Finding, Level } from "./scanner";

const severities: Record<Level, vscode.DiagnosticSeverity> = {
  HIGH: vscode.DiagnosticSeverity.Error,
  MEDIUM: vscode.DiagnosticSeverity.Warning,
  LOW: vscode.DiagnosticSeverity.Information
};

export function toDiagnostics(findings: Finding[], origin = new vscode.Position(0, 0)): vscode.Diagnostic[] {
  const position = (line: number, column: number): vscode.Position =>
    new vscode.Position(origin.line + line - 1, column - 1 + (line === 1 ? origin.character : 0));
  return findings.map(finding => {
    const diagnostic = new vscode.Diagnostic(
      new vscode.Range(position(finding.line, finding.column), position(finding.end_line, finding.end_column)),
      finding.title + " (" + finding.confidence.toLowerCase() + " confidence). " +
        finding.masked_preview + " " + finding.explanation + " " + finding.remediation,
      severities[finding.severity]
    );
    diagnostic.source = "InvisiScan";
    diagnostic.code = finding.rule_id;
    return diagnostic;
  });
}
