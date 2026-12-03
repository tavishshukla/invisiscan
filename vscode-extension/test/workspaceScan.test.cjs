const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const Module = require("node:module");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { setTimeout: delay } = require("node:timers/promises");

class Uri {
  constructor(fsPath) {
    this.scheme = "file";
    this.authority = "";
    this.fsPath = fsPath;
    this.path = fsPath.split(path.sep).join("/");
  }
  static joinPath(uri, ...segments) { return new Uri(path.join(uri.fsPath, ...segments)); }
  with({ path: replacement }) { return new Uri(replacement.split("/").join(path.sep)); }
  toString() { return "file://" + this.path; }
}

function fakeVscode(folders) {
  const watchers = new Map();
  const progress = [];
  return {
    watchers, progress, Uri,
    Position: class { constructor(line, character) { Object.assign(this, { line, character }); } },
    Range: class { constructor(start, end) { Object.assign(this, { start, end }); } },
    Diagnostic: class { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
    RelativePattern: class { constructor(base) { this.base = base; } },
    ProgressLocation: { Notification: 15 },
    window: {
      showInformationMessage() {},
      showErrorMessage() {},
      withProgress(options, callback) {
        assert.equal(options.cancellable, true);
        return callback({ report: update => progress.push(update.message) }, {
          isCancellationRequested: false,
          onCancellationRequested(listener) {
            progress.cancel = listener;
            return { dispose: () => { delete progress.cancel; } };
          }
        });
      }
    },
    workspace: {
      workspaceFolders: folders,
      getConfiguration() {
        const values = { maxInputBytes: 1024, exclude: ["*.skip"] };
        return { get: (name, fallback) => values[name] ?? fallback };
      },
      createFileSystemWatcher({ base }) {
        const events = {};
        watchers.set(base, events);
        return {
          onDidCreate: callback => { events.create = callback; },
          onDidChange: callback => { events.change = callback; },
          onDidDelete: callback => { events.delete = callback; },
          dispose: () => watchers.delete(base)
        };
      }
    }
  };
}

async function waitFor(condition) {
  for (let attempt = 0; attempt < 200; attempt++) {
    if (condition()) return;
    await delay(25);
  }
  assert.fail("Workspace watcher update did not complete");
}

test("workspace command scans closed files across roots and updates only changed paths", async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "invisiscan-session-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const uri = name => new Uri(path.join(root, name));
  const folders = ["first", "first/nested", "second"].map(name => ({ uri: uri(name) }));
  await Promise.all(folders.map(folder => fs.mkdir(folder.uri.fsPath, { recursive: true })));
  const vscode = fakeVscode(folders);
  const load = Module._load;
  Module._load = function (request, ...args) {
    return request === "vscode" ? vscode : load.call(this, request, ...args);
  };
  let WorkspaceScan;
  try {
    ({ WorkspaceScan } = require("../out/workspaceScan"));
  } finally {
    Module._load = load;
  }

  const reports = [];
  const updates = [];
  const workspace = new WorkspaceScan({ appendLine: value => reports.push(value) },
    (uri, diagnostics) => updates.push([uri.fsPath, diagnostics.length]), () => {});
  t.after(() => workspace.dispose());
  const synthetic = "API_KEY=syntheticWorkspaceValue";
  const fixtures = {
    "first/.gitignore": "ignored.env\n",
    "first/live.env": synthetic,
    "first/ignored.env": synthetic,
    "first/excluded.skip": synthetic,
    "first/oversize.txt": synthetic + " ".repeat(1100),
    "first/nested/nested.env": synthetic,
    "second/independent.env": synthetic
  };
  await Promise.all(Object.entries(fixtures).map(([name, text]) => fs.writeFile(uri(name).fsPath, text)));

  await workspace.scanWorkspace();
  assert.ok(vscode.progress.length > 0);
  for (const name of ["first/live.env", "first/nested/nested.env", "second/independent.env"]) {
    const diagnostics = workspace.get(uri(name));
    assert.equal(diagnostics.length, 1, name);
    assert.equal(diagnostics[0].code, "credential_assignment");
    assert.equal(updates.filter(([file]) => file === uri(name).fsPath).length, 1);
  }
  for (const name of ["first/ignored.env", "first/excluded.skip", "first/oversize.txt"]) {
    assert.equal(workspace.get(uri(name)).length, 0, name);
  }

  const secondRootWatcher = vscode.watchers.get(folders[2]);
  const changed = uri("second/new.env");
  updates.length = 0;
  await fs.writeFile(changed.fsPath, synthetic);
  secondRootWatcher.create(changed);
  secondRootWatcher.change(changed);
  await waitFor(() => workspace.get(changed).length === 1);
  assert.deepEqual(updates, [[changed.fsPath, 1]]);

  await fs.writeFile(changed.fsPath, "Harmless");
  secondRootWatcher.change(changed);
  await waitFor(() => workspace.get(changed).length === 0);
  await fs.unlink(uri("second/independent.env").fsPath);
  secondRootWatcher.delete(uri("second/independent.env"));
  await waitFor(() => workspace.get(uri("second/independent.env")).length === 0);

  const ignore = uri("first/.gitignore");
  await fs.writeFile(ignore.fsPath, "live.env\n");
  vscode.watchers.get(folders[0]).change(ignore);
  await waitFor(() => workspace.get(uri("first/live.env")).length === 0 && workspace.get(uri("first/ignored.env")).length === 1);
  const cancelled = workspace.scanWorkspace();
  vscode.progress.cancel();
  await cancelled;
  assert.equal(workspace.get(uri("first/nested/nested.env")).length, 1);
  assert.ok(reports.some(report => report.startsWith("Workspace changes scanned")));
});
