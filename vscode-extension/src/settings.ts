import * as vscode from "vscode";
import { normalizeRules } from "./scanner";

export function scanSettings(uri: vscode.Uri) {
  const config = vscode.workspace.getConfiguration("invisiscan", uri);
  const bytes = config.get<unknown>("maxInputBytes");
  const patterns = config.get<unknown>("exclude");
  return {
    maxBytes: typeof bytes === "number" && Number.isFinite(bytes)
      ? Math.min(50 * 1024 * 1024, Math.max(1024, Math.floor(bytes)))
      : 5 * 1024 * 1024,
    detection: normalizeRules(config.get("rules"), config.get("modules")),
    excludes: Array.isArray(patterns)
      ? patterns.filter((value): value is string => typeof value === "string" && value.length > 0 && value.length <= 256).slice(0, 100)
      : [],
    respectGitIgnore: config.get<boolean>("respectGitIgnore", true) !== false
  };
}
