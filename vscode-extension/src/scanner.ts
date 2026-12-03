/** Local, dependency-free scanner used by the VS Code extension. */
export type Finding = {
  rule_id: string;
  title: string;
  severity: "HIGH" | "MEDIUM" | "LOW";
  explanation: string;
  start: number;
  end: number;
  masked_preview: string;
  remediation: string;
};

type Rule = {
  id: string; title: string; severity: Finding["severity"];
  explanation: string; pattern: RegExp; group?: number;
  remediation?: string;
};

const rules: Rule[] = [
  { id: "private_key_block", title: "Private-key block", severity: "HIGH", explanation: "This resembles a complete PEM private-key block.", pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{0,65536}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
  { id: "private_key_header", title: "Private-key header", severity: "HIGH", explanation: "This resembles the beginning of a PEM private-key block.", pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
  { id: "github_token", title: "Possible GitHub token", severity: "HIGH", explanation: "This resembles a GitHub access-token format.", pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { id: "gitlab_token", title: "Possible GitLab token", severity: "HIGH", explanation: "This resembles a GitLab personal access-token format.", pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { id: "aws_access_key", title: "Possible AWS access-key ID", severity: "HIGH", explanation: "This resembles an AWS access-key identifier.", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "openai_style_key", title: "Possible AI-service API key", severity: "HIGH", explanation: "This resembles an API-key format used by an AI service.", pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: "google_api_key", title: "Possible Google API key", severity: "HIGH", explanation: "This resembles a Google API-key format.", pattern: /\bAIza[0-9A-Za-z_-]{30,}\b/g },
  { id: "slack_token", title: "Possible Slack token", severity: "HIGH", explanation: "This resembles a Slack access-token format.", pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { id: "stripe_secret_key", title: "Possible Stripe secret key", severity: "HIGH", explanation: "This resembles a Stripe secret or restricted-key format.", pattern: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g },
  { id: "npm_token", title: "Possible npm token", severity: "HIGH", explanation: "This resembles an npm access-token format.", pattern: /\bnpm_[A-Za-z0-9]{30,}\b/g },
  { id: "jwt", title: "Possible JSON Web Token", severity: "HIGH", explanation: "This resembles a three-part JSON Web Token; its signature and validity are not checked.", pattern: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g },
  { id: "bearer_token", title: "Possible bearer token", severity: "HIGH", explanation: "Bearer tokens grant access to whoever possesses them.", pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gi, group: 0 },
  { id: "database_connection_string", title: "Database connection password", severity: "HIGH", explanation: "This resembles a database connection URI containing a password.", pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis):\/\/[^:\s/@]+:([^@\s/:]{6,})@/gi, group: 1 },
  { id: "cloud_secret_assignment", title: "Cloud secret assignment", severity: "HIGH", explanation: "This looks like a cloud-provider secret access key assignment.", pattern: /\b(?:[A-Za-z0-9_]*aws_secret_access_key|[A-Za-z0-9_]*azure_client_secret|[A-Za-z0-9_]*client_secret)\b\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{8,})["']?/gi, group: 1 },
  { id: "credential_assignment", title: "Credential-like assignment", severity: "HIGH", explanation: "This looks like a value assigned to a password, token, secret, or API-key field.", pattern: /\b(?:[A-Za-z_][A-Za-z0-9_]*_)?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|secret|password|passwd|pwd|private[_-]?key)["']?\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{8,})["']?/gi, group: 1 },
  { id: "email_address", title: "Email address", severity: "MEDIUM", explanation: "Email addresses can identify a person or an account.", pattern: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, remediation: "Remove the address or replace it with a fictional example address." },
  { id: "india_mobile", title: "Possible Indian mobile number", severity: "MEDIUM", explanation: "This resembles a 10-digit Indian mobile number, optionally with +91.", pattern: /(?<!\w)(?:\+91[\s-]?)?[6-9]\d{9}(?!\w)/g, remediation: "Remove the number or replace it with a clearly fictional example." },
  { id: "ipv4_address", title: "IPv4 address", severity: "LOW", explanation: "An IP address can identify a device or network in logs and diagnostics.", pattern: /(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])/g, remediation: "Check whether the address is sensitive in context; replace it with a documentation-only address if needed." }
];

const placeholders = new Set(["your_api_key", "your_api_token", "your_token", "your_password", "your_secret", "change_me", "changeme", "replace_me", "insert_here", "placeholder", "example_value", "dummy_value", "redacted", "null", "none", "undefined"]);
const rank = { HIGH: 3, MEDIUM: 2, LOW: 1 };

function mask(value: string): string {
  if (value.length <= 4) return "•".repeat(value.length);
  if (value.includes("@")) {
    const [local, domain] = value.split("@", 2);
    return local.slice(0, 1) + "•".repeat(Math.max(2, local.length - 1)) + "@" + domain;
  }
  return value.slice(0, 3) + "•".repeat(Math.min(24, Math.max(4, value.length - 3)));
}

function isPlaceholder(value: string): boolean {
  const normalized = value.trim().replace(/^["']|["']$/g, "").toLowerCase();
  return placeholders.has(normalized) ||
    (normalized.startsWith("$") && normalized.endsWith("}") && normalized.length <= 128) ||
    (normalized.length >= 6 && [...normalized].every(char => "*x•-_".includes(char)));
}

function isEmailInUriAuthority(text: string, start: number, end: number): boolean {
  const scheme = text.lastIndexOf("://", start);
  if (scheme < 0) return false;
  let authorityEnd = text.indexOf("/", scheme + 3);
  if (authorityEnd < 0) authorityEnd = text.length;
  return start < authorityEnd && end <= authorityEnd;
}

export function scanLocalText(text: string): Finding[] {
  const found: Finding[] = [];
  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    for (const match of text.matchAll(rule.pattern)) {
      const group = rule.group ?? 0;
      const value = Array.from(match)[group] ?? "";
      const relative = match[0].indexOf(value);
      const start = (match.index ?? 0) + Math.max(0, relative);
      const end = start + value.length;
      if (!value || (rule.id === "email_address" && isEmailInUriAuthority(text, start, end))) continue;
      if (["credential_assignment", "cloud_secret_assignment", "database_connection_string"].includes(rule.id) && isPlaceholder(value)) continue;
      found.push({
        rule_id: rule.id, title: rule.title, severity: rule.severity,
        explanation: rule.explanation, start, end, masked_preview: mask(value),
        remediation: rule.remediation ?? "Review the value and replace it with a safe placeholder before sharing."
      });
    }
  }

  found.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const merged: Finding[] = [];
  for (const item of found) {
    const previous = merged[merged.length - 1];
    if (!previous || item.start >= previous.end) { merged.push(item); continue; }
    const chosen = rank[item.severity] > rank[previous.severity] ? item : previous;
    merged[merged.length - 1] = {
      ...chosen, start: previous.start, end: Math.max(previous.end, item.end),
      masked_preview: "[overlapping sensitive text]"
    };
  }
  return merged;
}
