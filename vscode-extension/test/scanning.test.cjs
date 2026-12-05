const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { normalizeRules, scanLocalText } = require("../out/scanner");
const { WorkspaceFiles, readFileInput } = require("../out/workspaceFiles");
const { WorkerScanner } = require("../out/workerScanner");

const signal = () => new AbortController().signal;
const locations = async (files, entry, root) => {
  const paths = [];
  for await (const file of files.files(entry, signal(), () => assert.fail("workspace traversal failed"))) {
    paths.push(path.relative(root, file).split(path.sep).join("/"));
  }
  return paths.sort();
};

test("normalizes locations, redacts evidence and merges matches across rules", () => {
  const text = "😺 password=password\r\nAPI_KEY=ghp_A1B2C3D4E5F6G7H8I9J0\rcontact person@private.example";
  const findings = scanLocalText(text, "sample.env");
  assert.deepEqual(findings.map(f => [f.rule_id, f.line, f.column, f.end_column]), [
    ["credential_assignment", 1, 13, 21],
    ["github_token", 2, 9, 33],
    ["email_address", 3, 9, 31]
  ]);
  assert.equal(findings[0].category, "credential");
  assert.equal(findings[0].confidence, "MEDIUM");
  assert.equal(findings[0].source, "sample.env");
  assert.ok(!JSON.stringify(findings).includes("private.example"));
});

test("applies rule overrides and keeps email detection after URL text", () => {
  const overrides = normalizeRules({
    credential_assignment: { enabled: false },
    email_address: { severity: "HIGH" },
    unknown_rule: { enabled: true }
  }, { "network identifier": false });
  const input = "postgres://user:fakevalue123@server.example and person@example.test near 203.0.113.42\npassword=syntheticvalue";
  const findings = scanLocalText(input, null, overrides);
  assert.deepEqual(findings.map(f => [f.rule_id, f.severity]), [
    ["database_connection_string", "HIGH"], ["email_address", "HIGH"]
  ]);
  assert.equal(input.slice(findings[1].start, findings[1].end), "person@example.test");
});

test("uses nested ignore rules and root-relative exclusions for full and changed-file scans", async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "invisiscan-files-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const dir of ["src", "logs", "private", "nested", "node_modules"]) {
    await fs.mkdir(path.join(root, dir));
  }
  const files = {
    ".gitignore": "*.env\n!visible.env\nprivate/\n",
    "visible.env": "password=syntheticvalue",
    "hidden.env": "password=syntheticvalue",
    "src/.gitignore": "!local.env\n/tmp.txt\n",
    "src/local.env": "password=syntheticvalue",
    "src/tmp.txt": "password=syntheticvalue",
    "src/app.ts": "password=syntheticvalue",
    "logs/a.log": "password=syntheticvalue",
    "private/.gitignore": "!keep.txt\n",
    "private/keep.txt": "password=syntheticvalue",
    "nested/app.ts": "password=syntheticvalue",
    "node_modules/dep.js": "password=syntheticvalue"
  };
  for (const [name, text] of Object.entries(files)) await fs.writeFile(path.join(root, name), text);
  if (process.platform !== "win32") await fs.symlink(path.join(root, "src"), path.join(root, "link"));
  const workspace = new WorkspaceFiles(root, ["logs/**"], true, [path.join(root, "nested")]);
  assert.deepEqual(await locations(workspace, root, root), [
    ".gitignore", "src/.gitignore", "src/app.ts", "src/local.env", "visible.env"
  ]);
  for (const name of ["src/tmp.txt", "private/keep.txt", "nested/app.ts", "link/app.ts", "src/missing.ts"]) {
    assert.deepEqual(await locations(workspace, path.join(root, name), root), []);
  }
  assert.deepEqual(await locations(workspace, path.join(root, "src/local.env"), root), ["src/local.env"]);
  const unfiltered = new WorkspaceFiles(root, [], false);
  assert.deepEqual(await locations(unfiltered, path.join(root, "hidden.env"), root), ["hidden.env"]);
});

test("reads only bounded regular UTF-8 files and supports cancellation", async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "invisiscan-input-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const file = path.join(root, "test");
  await fs.writeFile(file, "\uFEFFabc");
  assert.deepEqual(await readFileInput(file, 6, signal()), { text: "abc" });
  assert.deepEqual(await readFileInput(file, 5, signal()), { skipped: true });
  for (const data of [[0, 65], [255, 65]]) {
    await fs.writeFile(file, Uint8Array.from(data));
    assert.deepEqual(await readFileInput(file, 6, signal()), { skipped: true });
  }
  await assert.rejects(readFileInput(file, 6, AbortSignal.abort()), { name: "AbortError" });
  const walker = new WorkspaceFiles(root, [], true);
  await assert.rejects(walker.files(root, AbortSignal.abort(), () => {}).next(), { name: "AbortError" });
});

test("worker handles cancellation and accepts another scan afterwards", async t => {
  const scanner = new WorkerScanner();
  t.after(() => scanner.dispose());
  const request = { text: "API_KEY=syntheticvalue", source: "a.env", detection: {}, maxBytes: 1024 };
  assert.deepEqual(await scanner.scan({ ...request, maxBytes: 1 }, signal()), { skipped: true });
  const cancellation = new AbortController();
  const scan = scanner.scan({ ...request, text: "A".repeat(1e6), maxBytes: 1e6 }, cancellation.signal);
  await Promise.resolve();
  cancellation.abort();
  await assert.rejects(scan, { name: "AbortError" });
  const { findings } = await scanner.scan(request, signal());
  assert.equal(findings[0].rule_id, "credential_assignment");
});

test("redaction preserves surrounding text and handles Unicode and overlapping rules", () => {
  const { redactText } = require("../out/redaction");
  const text = "🧪 API_KEY=ghp_A1B2C3D4E5F6G7H8I9J0\r\nContact person@example.test";
  assert.equal(redactText(text, scanLocalText(text)), "🧪 API_KEY=[REDACTED]\r\nContact [REDACTED]");
  assert.throws(() => redactText(text, [{ start: 2, end: text.length + 1 }]), /Invalid redaction range/);
});


test("redacts complete credential literals, including punctuation, escaped quotes and secret_key fields", () => {
  const { redactText } = require("../out/redaction");
  const cases = [
  [
    "password = \"FakePassword@123\"",
    "password = \"[REDACTED]\""
  ],
  [
    "secret_key = \"dummy_secret_key_123456789\"",
    "secret_key = \"[REDACTED]\""
  ],
  [
    "client_secret = 'sample with spaces !@#$%^&*()'",
    "client_secret = '[REDACTED]'"
  ],
  [
    "{\"secretKey\": \"fake!with/slash\", \"other\": 7}",
    "{\"secretKey\": \"[REDACTED]\", \"other\": 7}"
  ],
  [
    "password = \"abc\\\"def@123\"",
    "password = \"[REDACTED]\""
  ],
  [
    "password=FakePassword@123 # comment",
    "password=[REDACTED] # comment"
  ],
  [
    "PASSWORD=\"x\"",
    "PASSWORD=\"[REDACTED]\""
  ],
  [
    "API_KEY=\"YOUR_API_KEY\"\nsecret_key=\"[REDACTED]\"\nprint(\"ok\")",
    "API_KEY=\"YOUR_API_KEY\"\nsecret_key=\"[REDACTED]\"\nprint(\"ok\")"
  ],
  [
    "password = os.getenv(\"PASSWORD\")",
    "password = os.getenv(\"PASSWORD\")"
  ],
  [
    "password = process.env.PASSWORD",
    "password = process.env.PASSWORD"
  ],
  [
    "password = \"pass with space\"",
    "password = \"[REDACTED]\""
  ],
  [
    "AWS_SECRET_ACCESS_KEY=\"fake!Cloud@Secret123\"",
    "AWS_SECRET_ACCESS_KEY=\"[REDACTED]\""
  ],
  [
    "signing_key = 'don\\'t-leak-this!'",
    "signing_key = '[REDACTED]'"
  ]
];
  for (const [input, expected] of cases) {
    assert.equal(redactText(input, scanLocalText(input)), expected);
  }
});
