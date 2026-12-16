/**
 * Utilities for threaded parallel execution using Web Workers.
 * @module
 */

import modWasm from './targets/wasm_threads/worker_pool.js';

/*
Details:

- We need fast command processing, using atomics instead of messages
  - Spinlock would be too slow with messages
- Main issue with atomics is that thread cannot do anything when it is waiting
  - In node.js: even console.log would get blocked
  - Means we cannot have multiple modules waiting on different atomics inside of a pool

We need 2 modes:

- Fast: Swift atomics mode which waits globally for all modules
- Slow: Message receiving mode for code/memory, since we cannot pass memory via atomics

Installation:

- module calls `pool.install` instead of `initWorkers`
- `pool.install` creates new id, returns that to module. Internally:
  - increment pending for all workers
  - notify all workers about "pending install" CMD=1
    - if worker did not get started yet, it will still see pending and will wait for install
    - for workers which weren't started, we send "install" via callback on initWorkers
- When pool worker sees cmd=1, if pending is not zero, it will exit, then
  message handler installs new module and re-starts worker
- A worker, after registering a new module, does
  'initWorker(notifyOnly=1)' on the module to set the "online" flag

How call works:

- Module sees that it uses pool, then after doing '_worker_notify' via '_worker_notifyBridge'.
  it will call 'pool_notify' with module id.
- Pool notify sets local cmd to module id, notify pool workers as usual
- Pool worker sees local cmd, then calls 'workerProcess', which calls the
  internal per-module initWorker(doOnce=1)
*/

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Compiled worker-pool module factory for threaded backends. */
export type WorkerPoolModule = (
  imports?: any,
  pool?: any
) => {
  readonly memory: Uint8Array;
  readonly segments: Record<string, Uint8Array | ReadonlyArray<Uint8Array>>;
  _worker_notify(v0: number, v1: number): number;
  _worker_online(): number;
  initWorker(v0: number): void;
  mainInstalled(v0: number): void;
  mainReset(): void;
  stopWorker(v0: number): void;
  workerInstalled(v0: number, v1: number): number;
};

/**
 * Shared worker-pool controller for threaded backends.
 * @param mod - compiled worker-pool module factory.
 */
export class WorkerPool {
  //  limit: number;
  private mod: any;
  private registry: Record<number, { code: any; memory: any }>;
  private pos: number;
  constructor(mod: WorkerPoolModule) {
    //  this.limit = 31; // 32 bitmask + main
    // <16 reserved for internal commands:
    // 0: wait
    // 1: install
    this.pos = 16;
    this.registry = {};
    this.setModule(mod);
  }
  private setModule(mod: WorkerPoolModule): void {
    this.mod = mod(
      {
        env: {
          // Notify workers that was started after we had install
          onWorkerInstall: (w: any, _id: number) => {
            w.postMessage({ type: 'install', registry: this.registry });
          },
        },
      },
      undefined
    );
  }
  // NOTE: re-uses code from js.ts
  // Generated worker_pool.js starts root workers in setModule().
  // This placeholder does not restart after stop().
  private async initWorkers(): Promise<void> {}
  private workerMask(): number {
    let mask = 0;
    // Generated worker_pool.js assigns worker ids from 1, so bit 0 is not a worker.
    for (let i = 0; i < this.mod.workers.length; i++) mask |= 1 << (i + 1);
    return mask >>> 0;
  }
  private expectedWorkers(): number {
    let W =
      typeof navigator !== 'undefined' && navigator.hardwareConcurrency
        ? navigator.hardwareConcurrency
        : 4;
    const proc = (globalThis as any).process;
    const envW = typeof proc !== 'undefined' && +proc.env.AWASM_WORKERS;
    if (envW) W = Math.min(W, envW);
    return Math.max(0, Math.min(W, 32) - 1);
  }
  _fmtMask(mask: number): string {
    return mask.toString(2).padStart(32, '0');
  }
  // "Public" API
  // Module may call those
  notify(regId: number, mask: number): void {
    this.mod._worker_notify(regId, mask);
  }
  online(): number {
    const res = this.mod._worker_online();
    return res;
  }
  install(code: any, memory: any): number {
    const id = this.pos++;
    this.registry[id] = { code, memory };
    let notified = 0;
    for (const w of this.mod.workers) {
      w.postMessage({ type: 'install', registry: { [id]: { code, memory } } });
      notified++;
    }
    this.mod.mainInstalled(id);
    return id;
  }
  //
  // User may call those
  // setLimit(limit: number) {
  //   if (limit < 0 || limit > 31) throw new Error(`wrong limit: ${limit} expected [0...31)`);
  //   this.limit = limit;
  // }
  async waitOnline(): Promise<void> {
    const expected = this.expectedWorkers();
    for (let tries = 0; ; tries++) {
      const online = this.mod._worker_online() >>> 0;
      const mask = this.workerMask();
      const count = this.mod.workers.length;
      let pending = 0;
      if (typeof this.mod.registryInfo === 'function') {
        for (let i = 1; i <= count; i++) pending += this.mod.registryInfo(i)[0];
      }
      if (mask !== 0 && count >= expected && online === mask && pending === 0) break;
      if (expected === 0 || (mask === 0 && tries >= 25)) break;
      await sleep(20);
    }
  }
  start(): void {
    this.initWorkers();
  }
  stop(): void {
    for (const w of this.mod.workers) w.terminate();
    this.mod.mainReset();
  }
}

// Keep the default pool tree-shakeable when only WorkerPool is imported.
/** Default shared worker pool for wasm_threads targets. */
export const WP: WorkerPool = /* @__PURE__ */ new WorkerPool(modWasm);
