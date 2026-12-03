import { parentPort } from "node:worker_threads";
import { scanLocalText, type RuleSettings, type Finding } from "./scanner";

export interface ScanRequest {
  text: string;
  source: string;
  detection: RuleSettings;
  maxBytes: number;
}

export type ScanResponse = { findings: Finding[] } | { skipped: true } | { failed: true };

parentPort?.on("message", ({ text, source, detection, maxBytes }: ScanRequest) => {
  let response: ScanResponse;
  try {
    response = Buffer.byteLength(text, "utf8") > maxBytes || text.slice(0, 8192).includes("\0")
      ? { skipped: true }
      : { findings: scanLocalText(text, source, detection) };
  } catch {
    response = { failed: true };
  }
  parentPort?.postMessage(response);
});
