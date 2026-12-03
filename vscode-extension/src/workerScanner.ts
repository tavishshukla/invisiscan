import { join } from "node:path";
import { Worker } from "node:worker_threads";
import type { ScanRequest, ScanResponse } from "./scanWorker";

export class WorkerScanner {
  private worker?: Worker;
  private tail: Promise<void> = Promise.resolve();
  private readonly lifetime = new AbortController();

  scan(request: ScanRequest, signal: AbortSignal): Promise<ScanResponse> {
    const result = this.tail.then(() => this.run(request, signal));
    this.tail = result.then(() => undefined, () => undefined);
    return result;
  }

  private run(request: ScanRequest, signal: AbortSignal): Promise<ScanResponse> {
    signal.throwIfAborted();
    const lifetime = this.lifetime.signal;
    lifetime.throwIfAborted();
    const worker = this.worker ??= new Worker(join(__dirname, "scanWorker.js"));
    return new Promise((resolve, reject) => {
      const cleanup = () => {
        clearTimeout(deadline);
        worker.off("message", receive);
        worker.off("error", failed);
        worker.off("exit", failed);
        signal.removeEventListener("abort", abort);
        lifetime.removeEventListener("abort", abort);
      };
      const stop = () => {
        cleanup();
        this.worker = undefined;
        void worker.terminate();
      };
      const receive = (response: ScanResponse) => { cleanup(); resolve(response); };
      const failed = () => { stop(); resolve({ failed: true }); };
      const abort = () => { stop(); reject(signal.reason ?? lifetime.reason); };
      const deadline = setTimeout(failed, 5000);
      worker.once("message", receive);
      worker.once("error", failed);
      worker.once("exit", failed);
      signal.addEventListener("abort", abort, { once: true });
      lifetime.addEventListener("abort", abort, { once: true });
      worker.postMessage(request);
    });
  }

  dispose(): void {
    this.lifetime.abort();
    if (this.worker) void this.worker.terminate();
    this.worker = undefined;
  }
}
