import type { Finding } from "./scanner";

export function redactText(text: string, findings: readonly Pick<Finding, "start" | "end">[]): string {
  const chunks: string[] = [];
  let cursor = 0;
  for (const { start, end } of findings) {
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < cursor || end <= start || end > text.length) {
      throw new Error("Invalid redaction range.");
    }
    chunks.push(text.slice(cursor, start), "[REDACTED]");
    cursor = end;
  }
  chunks.push(text.slice(cursor));
  return chunks.join("");
}
