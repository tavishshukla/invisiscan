const assert = require("node:assert/strict");
const Module = require("node:module");
const test = require("node:test");

test("Copy Redacted Text replaces the clipboard after scanning the selection", async t => {
  const commands = new Map();
  const subscriptions = [];
  const source = "password=syntheticPrivateValue";
  let selected = source;
  let clipboard = source;
  const selection = { start: 0, get end() { return selected.length; }, isEmpty: false, active: { line: 0 } };
  const uri = { scheme: "file", toString: () => "file:///example.env" };
  const editor = { selection, selections: [selection], document: {
    uri, lineAt: () => ({ rangeIncludingLineBreak: selection }), offsetAt: offset => offset, getText: () => selected
  } };
  const vscode = {
    workspace: {
      registerTextDocumentContentProvider() { return { dispose() {} }; },
      onDidChangeConfiguration() { return { dispose() {} }; },
      getConfiguration() { return { get: (_name, fallback) => fallback }; }
    },
    commands: { executeCommand() {}, registerCommand: (id, run) => commands.set(id, run) },
    env: { clipboard: { writeText: async text => { clipboard = text; } } },
    ProgressLocation: { Notification: 15 },
    window: {
      activeTextEditor: editor,
      withProgress: async (_options, run) => run({}, {
        isCancellationRequested: false,
        onCancellationRequested: () => ({ dispose() {} })
      }),
      showInformationMessage() {}, showWarningMessage() {}, showErrorMessage() {}, setStatusBarMessage() {}
    }
  };
  const load = Module._load;
  Module._load = function (name, ...args) {
    return name === "vscode" ? vscode : load.call(this, name, ...args);
  };
  try {
    require("../out/redactionPreview").registerRedactionPreview({ subscriptions });
  } finally {
    Module._load = load;
  }
  t.after(() => subscriptions[0].dispose());
  await commands.get("invisiscan.copyRedactedText")();
  assert.equal(clipboard, "password=[REDACTED]");
  assert.equal(editor.document.getText(), source);
  selection.isEmpty = true;
  clipboard = source;
  await commands.get("invisiscan.copyRedactedText")(true);
  assert.equal(clipboard, "password=[REDACTED]");
  selection.isEmpty = false;
  selected = "Nothing sensitive here";
  await commands.get("invisiscan.copyRedactedText")();
  assert.equal(clipboard, "Nothing sensitive here");
  // Unsupported multi-selection must never fall back to copying raw text.
  selected = source;
  editor.selections = [selection, selection];
  await commands.get("invisiscan.copyRedactedText")();
  assert.equal(clipboard, "Nothing sensitive here");
  editor.selections = [selection];
  selected = "a".repeat(5 * 1024 * 1024 + 1);
  await commands.get("invisiscan.copyRedactedText")();
  assert.equal(clipboard, "Nothing sensitive here");
});

test("normal copy shortcut is enabled by default and limited to editor focus", () => {
  const manifest = require("../package.json");
  const binding = manifest.contributes.keybindings.find(b => b.command === "invisiscan.copyRedactedText");
  assert.equal(binding.key, "ctrl+c");
  assert.equal(binding.mac, "cmd+c");
  assert.match(binding.when, /^editorTextFocus &&/);
  assert.match(binding.when, /!invisiscan\.redactOnCopyDisabled/);
  assert.match(binding.when, /resourceScheme != invisiscan-preview/);
  assert.equal(manifest.contributes.configuration.properties["invisiscan.redactOnCopy"].default, true);
});
