const assert = require("node:assert/strict");
const Module = require("node:module");
const test = require("node:test");

test("Copy Redacted Text replaces the clipboard after scanning the selection", async t => {
  const commands = new Map();
  const subscriptions = [];
  const source = "password=syntheticPrivateValue";
  let selected = source;
  let clipboard = source;
  const selection = { start: 0, get end() { return selected.length; }, isEmpty: false };
  const uri = { scheme: "file", toString: () => "file:///example.env" };
  const editor = { selection, selections: [selection], document: {
    uri, offsetAt: offset => offset, getText: () => selected
  } };
  const vscode = {
    workspace: {
      registerTextDocumentContentProvider() { return { dispose() {} }; },
      getConfiguration() { return { get: (_name, fallback) => fallback }; }
    },
    commands: { registerCommand: (id, run) => commands.set(id, run) },
    env: { clipboard: { writeText: async text => { clipboard = text; } } },
    ProgressLocation: { Notification: 15 },
    window: {
      activeTextEditor: editor,
      withProgress: async (_options, run) => run({}, {
        isCancellationRequested: false,
        onCancellationRequested: () => ({ dispose() {} })
      }),
      showInformationMessage() {}, showWarningMessage() {}, showErrorMessage() {}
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
  selected = "Nothing sensitive here";
  await commands.get("invisiscan.copyRedactedText")();
  assert.equal(clipboard, "password=[REDACTED]");
});
