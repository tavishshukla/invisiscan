import { constants } from "node:fs";
import { lstat, open, opendir } from "node:fs/promises";
import { basename, isAbsolute, join, relative, sep } from "node:path";
import ignore, { type Ignore } from "ignore";
import picomatch from "picomatch";

const defaultExcluded = new Set([".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", "dist", "build"]);
const ignoreBytes = 1024 * 1024;
const utf8 = new TextDecoder("utf-8", { fatal: true });

export type FileInput = { text: string } | { skipped: true } | { failed: true };

export async function readFileInput(path: string, limit: number, signal: AbortSignal): Promise<FileInput> {
  signal.throwIfAborted();
  // Check before opening to avoid following links and opening special devices.
  try {
    const stat = await lstat(path);
    if (!stat.isFile() || stat.size > limit) return { skipped: true };
    const file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    try {
      const opened = await file.stat();
      if (!opened.isFile() || opened.size > limit || opened.ino !== stat.ino || opened.dev !== stat.dev) {
        return { skipped: true };
      }
      const bytes = Buffer.alloc(opened.size + 1);
      let length = 0;
      while (length < bytes.length) {
        signal.throwIfAborted();
        const { bytesRead } = await file.read(bytes, length, bytes.length - length, null);
        if (!bytesRead) break;
        length += bytesRead;
      }
      if (length > opened.size || bytes.subarray(0, Math.min(length, 8192)).includes(0)) return { skipped: true };
      try {
        return { text: utf8.decode(bytes.subarray(0, length)) };
      } catch {
        return { skipped: true };
      }
    } finally {
      await file.close();
    }
  } catch {
    signal.throwIfAborted();
    return { failed: true };
  }
}

type IgnoreLayer = { directory: string; matcher: Ignore };

function relativePath(root: string, path: string): string | undefined {
  const name = relative(root, path);
  if (name === ".." || name.startsWith(".." + sep) || isAbsolute(name)) return undefined;
  return name.split(sep).join("/");
}

async function loadIgnore(directory: string, signal: AbortSignal): Promise<IgnoreLayer | undefined> {
  const path = join(directory, ".gitignore");
  try {
    const stat = await lstat(path);
    if (!stat.isFile()) return undefined;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
  const input = await readFileInput(path, ignoreBytes, signal);
  if (!("text" in input)) throw new Error("Could not read workspace ignore rules.");
  return { directory, matcher: ignore({ ignorecase: false }).add(input.text) };
}

export class WorkspaceFiles {
  private readonly matchesExclusion: (path: string) => boolean;
  private readonly nestedRoots: Set<string>;
  private readonly incrementalIgnores = new Map<string, IgnoreLayer | undefined>();

  constructor(private readonly root: string, patterns: string[], private readonly respectGitIgnore: boolean,
              nestedRoots: string[] = []) {
    this.matchesExclusion = picomatch(patterns, { dot: true, nonegate: true, maxLength: 256 });
    this.nestedRoots = new Set(nestedRoots);
  }

  private excluded(path: string, layers: IgnoreLayer[], directory: boolean): boolean {
    const relative = relativePath(this.root, path);
    if (!relative || defaultExcluded.has(basename(path).toLowerCase()) || this.nestedRoots.has(path)) return true;
    const entry = directory ? relative + "/" : relative;
    if (this.matchesExclusion(relative) || (directory && this.matchesExclusion(entry))) return true;
    let ignored = false;
    for (const layer of layers) {
      const name = relativePath(layer.directory, path);
      if (!name) continue;
      const result = layer.matcher.test(directory ? name + "/" : name);
      if (result.ignored || result.unignored) ignored = result.ignored;
    }
    return ignored;
  }

  private async withLocalIgnore(path: string, layers: IgnoreLayer[], signal: AbortSignal): Promise<IgnoreLayer[]> {
    if (!this.respectGitIgnore) return layers;
    const layer = await loadIgnore(path, signal);
    return layer ? [...layers, layer] : layers;
  }

  // Walk from the root for change events so that parent ignore rules and symlinks
  // get the same treatment as they do during a complete scan.
  async *files(start: string, signal: AbortSignal, onError: () => void): AsyncGenerator<string> {
    const name = relativePath(this.root, start);
    if (name === undefined) return;
    if (!name) {
      yield* this.walk(this.root, [], signal, onError);
      return;
    }
    let directory = this.root;
    const layers: IgnoreLayer[] = [];
    const segments = name.split("/");
    try {
      for (const [index, part] of segments.entries()) {
        signal.throwIfAborted();
        if (this.respectGitIgnore) {
          if (!this.incrementalIgnores.has(directory)) {
            this.incrementalIgnores.set(directory, await loadIgnore(directory, signal));
          }
          const layer = this.incrementalIgnores.get(directory);
          if (layer) layers.push(layer);
        }
        const path = join(directory, part);
        const stat = await lstat(path);
        if (this.excluded(path, layers, stat.isDirectory())) return;
        const isTarget = index === segments.length - 1;
        if (stat.isDirectory()) {
          if (isTarget) {
            yield* this.walk(path, layers, signal, onError);
            return;
          }
          directory = path;
        } else {
          if (isTarget && stat.isFile()) yield path;
          return;
        }
      }
    } catch (error) {
      signal.throwIfAborted();
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") onError();
    }
  }

  private async *walk(directory: string, parents: IgnoreLayer[], signal: AbortSignal, onError: () => void): AsyncGenerator<string> {
    signal.throwIfAborted();
    try {
      const layers = await this.withLocalIgnore(directory, parents, signal);
      const entries = await opendir(directory);
      for await (const entry of entries) {
        signal.throwIfAborted();
        const path = join(directory, entry.name);
        if (this.excluded(path, layers, entry.isDirectory())) continue;
        if (entry.isDirectory()) yield* this.walk(path, layers, signal, onError);
        else if (entry.isFile()) yield path;
      }
    } catch (error) {
      signal.throwIfAborted();
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") onError();
    }
  }
}
