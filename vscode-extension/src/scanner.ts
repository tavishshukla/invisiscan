export type Level = "HIGH" | "MEDIUM" | "LOW";
type RuleOverrides = Record<string, { enabled?: boolean; severity?: Level }>;
export interface RuleSettings {
  rules?: RuleOverrides;
  modules?: Record<string, boolean>;
}

export interface Finding {
  rule_id: string;
  title: string;
  category: string;
  severity: Level;
  confidence: Level;
  explanation: string;
  remediation: string;
  masked_preview: string;
  source: string | null;
  engine: "invisiscan";
  start: number;
  end: number;
  line: number;
  column: number;
  end_line: number;
  end_column: number;
}

type Match = Omit<Finding, "line" | "column" | "end_line" | "end_column">;
type RuleDefinition = Pick<Finding, "rule_id" | "title" | "category" | "severity" | "confidence" |
  "explanation" | "remediation"> & {
  pattern: string;
  ignore_case: boolean;
  secret_group: number | number[];
};
type Rule = Omit<RuleDefinition, "pattern" | "ignore_case" | "secret_group"> & {
  pattern: RegExp;
  secretGroup: number | number[];
};

const definitions: RuleDefinition[] = require("./rules.json");
const modules = new Map<string, Rule[]>();
const ruleIds = new Set<string>();
for (const { pattern, ignore_case, secret_group, ...metadata } of definitions) {
  const rules = modules.get(metadata.category) ?? [];
  rules.push({ ...metadata, secretGroup: secret_group, pattern: new RegExp(pattern, ignore_case ? "dgi" : "dg") });
  modules.set(metadata.category, rules);
  ruleIds.add(metadata.rule_id);
}

const rank = { HIGH: 3, MEDIUM: 2, LOW: 1 };
const placeholders = new Set(["your_api_key", "your_api_token", "your_token", "your_password", "your_secret", "change_me", "changeme", "replace_me", "insert_here", "placeholder", "example_value", "dummy_value", "redacted", "[redacted]", "[redacted:credential]", "null", "none", "undefined"]);
const placeholderRules = new Set(["credential_assignment", "cloud_secret_assignment", "database_connection_string"]);
const candidateLimit = 10_000;

export function normalizeRules(input: unknown, categories: unknown): RuleSettings {
  const enabledModules: Record<string, boolean> = {};
  if (categories && typeof categories === "object") {
    for (const [category, enabled] of Object.entries(categories)) {
      if (modules.has(category) && typeof enabled === "boolean") enabledModules[category] = enabled;
    }
  }
  const rules: RuleOverrides = {};
  if (!input || typeof input !== "object") return { rules, modules: enabledModules };
  for (const [id, setting] of Object.entries(input)) {
    if (!ruleIds.has(id) || !setting || typeof setting !== "object") continue;
    const { enabled, severity } = setting;
    rules[id] = {
      enabled: typeof enabled === "boolean" ? enabled : undefined,
      severity: severity === "HIGH" || severity === "MEDIUM" || severity === "LOW" ? severity : undefined
    };
  }
  return { rules, modules: enabledModules };
}

function isPlaceholder(value: string): boolean {
  const normalized = value.trim().replace(/^["']|["']$/g, "").toLowerCase();
  return placeholders.has(normalized) ||
    (normalized.startsWith("$") && normalized.endsWith("}") && normalized.length <= 128) ||
    (normalized.length >= 6 && /^[*x•_-]+$/.test(normalized));
}

function* scanModule(text: string, rules: Rule[], overrides: RuleOverrides, source: string | null): Iterable<Match> {
  for (const { pattern, secretGroup, ...rule } of rules) {
    const override = overrides[rule.rule_id];
    if (override?.enabled === false) continue;
    const authorities = rule.rule_id === "email_address" && text.includes("://")
      ? text.matchAll(/(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/\s"'<>?#]+/dg)
      : undefined;
    let authority = authorities?.next().value?.indices?.[0];
    for (const match of text.matchAll(pattern)) {
      const groups = Array.isArray(secretGroup) ? secretGroup : [secretGroup];
      const group = groups.find(g => match.indices?.[g] !== undefined);
      if (group === undefined) continue;
      const [start, end] = match.indices![group];
      while (authority && authority[1] <= start) authority = authorities?.next().value?.indices?.[0];
      if (authority && authority[0] <= start && end <= authority[1]) continue;
      if (placeholderRules.has(rule.rule_id) && isPlaceholder(match[group])) continue;
      yield { ...rule, severity: override?.severity ?? rule.severity, source, engine: "invisiscan",
        start, end, masked_preview: "[redacted]" };
    }
  }
}

export function scanLocalText(text: string, source: string | null = null, settings: RuleSettings = {}): Finding[] {
  const candidates: Match[] = [];
  const overrides = settings.rules ?? {};
  for (const [category, rules] of modules) {
    if (settings.modules?.[category] === false) continue;
    for (const match of scanModule(text, rules, overrides, source)) {
      if (candidates.length === candidateLimit) throw new Error("Finding limit reached for this file.");
      candidates.push(match);
    }
  }
  candidates.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: Match[] = [];
  for (const match of candidates) {
    const previous = merged.at(-1);
    if (!previous || match.start >= previous.end) {
      merged.push(match);
      continue;
    }
    const chosen = rank[match.severity] > rank[previous.severity] ? match : previous;
    merged[merged.length - 1] = { ...chosen, start: previous.start, end: Math.max(previous.end, match.end),
      masked_preview: "[overlapping sensitive text]" };
  }

  const breaks = text.matchAll(/\r\n|\r|\n/g);
  let nextBreak = breaks.next().value;
  let line = 1;
  let lineStart = 0;
  function position(offset: number): [number, number] {
    while (nextBreak && nextBreak.index! + nextBreak[0].length <= offset) {
      lineStart = nextBreak.index! + nextBreak[0].length;
      line++;
      nextBreak = breaks.next().value;
    }
    return [line, offset - lineStart + 1];
  }
  return merged.map(match => {
    const [line, column] = position(match.start);
    const [end_line, end_column] = position(match.end);
    return { ...match, line, column, end_line, end_column };
  });
}
