/**
 * Internal utilities shared across awasm-noble modules. Not part of the public API.
 * @module
 */
import type { HashInstance } from './hashes-abstract.ts';
import { abytes, anumber, isBytes, isLE, type AsyncFn, type AsyncOpts } from './utils.ts';

export function aobject<T extends object>(obj: unknown, kind: string): T {
  if (!(typeof obj === 'object' && obj !== null))
    throw new Error(`expected ${kind} to be an object`);
  return obj as T;
}

const assertLE = (littleEndian = isLE) => {
  if (littleEndian) return;
  // Fail closed on BE for now: qemu-smoke checks still showed broken wasm outputs.
  throw new Error('big-endian platforms are unsupported');
};

assertLE();

export const __TEST: Readonly<{ assertLE: typeof assertLE }> = /* @__PURE__ */ Object.freeze({
  assertLE,
});

export function aoutput(out: any, instance: any): void {
  abytes(out, undefined, 'output');
  const min = aobject<{ outputLen: number }>(instance, 'instance').outputLen;
  anumber(min, 'instance.outputLen');
  if (out.length < min) {
    // Shared digestInto() contracts treat undersized destinations as a range problem, not a
    // generic runtime failure, so callers can distinguish "wrong type" from "too short".
    throw new RangeError('digestInto() expects output buffer of length at least ' + min);
  }
}

export function ahash<Opts>(h: HashInstance<Opts>): void {
  if (typeof h !== 'function' || typeof h.create !== 'function')
    throw new TypeError('Hash must created by hashes.mkHash');
  anumber(h.outputLen);
  anumber(h.blockLen);
  // HMAC and KDF callers treat these as real byte lengths; allowing zero lets fake wrappers pass
  // validation and can produce empty outputs instead of failing fast.
  if (h.outputLen < 1) throw new Error('"outputLen" must be >= 1');
  if (h.blockLen < 1) throw new Error('"blockLen" must be >= 1');
}

// JS `.fill(0)` can be surprisingly slow on large buffers; chunked `.set` tends to be faster.
// This is used by ciphers to clear large staging buffers without making perf unusable.
export const cleanFast: (dst: Uint8Array, len?: number) => void = (() => {
  let zero: Uint8Array | undefined;
  return (dst: Uint8Array, len: number = dst.length): void => {
    abytes(dst);
    anumber(len, 'len');
    if (len > dst.length)
      throw new Error(`"len" expected <= dst.length, got len=${len} dst.length=${dst.length}`);
    if (!len) return;
    // Keep the zero chunk inside the export so bundles that don't use cleanFast can drop it too.
    const chunk = zero || (zero = /* @__PURE__ */ new Uint8Array(1024 * 1024));
    let off = 0;
    for (; off + chunk.length <= len; off += chunk.length) dst.set(chunk, off);
    if (off < len) dst.fill(0, off, len);
  };
})();

// Fast copy for validated, in-bounds byte ranges (disjoint ranges only).
export function copyFast(
  dst: Uint8Array,
  dstPos: number,
  src: Uint8Array,
  srcPos: number,
  len: number
): void {
  if (len <= 0) return;
  if (srcPos === 0 && len === src.length) dst.set(src, dstPos);
  else if (len <= 64) for (let i = 0; i < len; i++) dst[dstPos + i] = src[srcPos + i];
  else dst.set(src.subarray(srcPos, srcPos + len), dstPos);
}

// Fast copy for validated, in-bounds 32-bit word ranges (disjoint ranges only).
export function copyFast32(
  dst: Uint32Array,
  dstPos: number,
  src: Uint32Array,
  srcPos: number,
  len: number
): void {
  if (len <= 0) return;
  if (len <= 64) for (let i = 0; i < len; i++) dst[dstPos + i] = src[srcPos + i];
  else dst.set(src.subarray(srcPos, srcPos + len), dstPos);
}

// Strict detached Uint8Array copy (rejects iterables / other typed arrays; avoids Buffer.slice aliasing).
export function copyBytes(bytes: Uint8Array): Uint8Array {
  return Uint8Array.from(abytes(bytes));
}

// Creates DER-encoded OID bytes for NIST hashes (2.16.840.1.101.3.4.2.<suffix>).
export const oidNist = (suffix: number) =>
  Uint8Array.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, suffix]);

type EmptyObj = {};
export function checkOpts<T1 extends EmptyObj, T2 extends EmptyObj>(
  defaults: T1,
  opts?: T2
): T1 & T2 {
  aobject(defaults, 'defaults');
  if (opts !== undefined) {
    if (isBytes(opts)) throw new TypeError('"opts" expected object, got Uint8Array');
    if (opts instanceof Date) throw new TypeError('"opts" expected object, got Date');
    aobject(opts, 'opts');
  }
  const merged = Object.assign(defaults, opts);
  return merged as T1 & T2;
}

/** Factory that turns per-call async options into a progress/yield callback. */
export type AsyncSetup = (opts: AsyncOpts) => (inc?: number) => boolean;
type AsyncSetupMode = AsyncSetup & { isAsync?: boolean };

const progressError = 'onProgress callback must not start another operation before it returns';
let progressDepth = 0;
const progressCall = (callback: (progress: number) => void, progress: number) => {
  // Apply one uniform callback-extent policy even when wrappers use unrelated backends.
  progressDepth++;
  try {
    callback(progress);
  } finally {
    progressDepth--;
  }
};

export function mkAsync<T extends any[], R>(
  cb_: (setup: AsyncSetup, ...args: T) => Generator<unknown, R, unknown>
): AsyncFn<T, R> {
  const cb = cb_ as (setup: AsyncSetup, ...args: T) => Generator<unknown, R, unknown>;
  const genSetup = () => {
    let setupDone = false;
    let progressTotal = -1;
    let done = 0;
    let stateBytes = 0;
    let state: Uint8Array | undefined;
    let onSave = (_state: Uint8Array) => {};
    let onRestore = (_state: Uint8Array) => {};
    let onNextTick = async () => {};
    return {
      save: () => {
        if (!stateBytes) return;
        if (!state) state = new Uint8Array(stateBytes);
        onSave(state);
      },
      restore: () => {
        if (!state) return;
        onRestore(state);
      },
      cleanup: () => {
        if (state) state.fill(0);
      },
      nextTick: () => onNextTick(),
      onEnd: () => {
        // setup() can be skipped on explicit sync fast-paths.
        if (progressTotal < 0) return;
        if (done !== progressTotal)
          throw new Error(`done (${done}) < progressTotal(${progressTotal})`);
      },
      setup: (_opts: AsyncOpts) => {
        const rawOpts = _opts as AsyncOpts;
        if (setupDone) throw new Error('setup already called');
        setupDone = true;
        const opts = { ...rawOpts };
        if (opts.asyncTick === undefined) delete opts.asyncTick; // will override defaults otherwise
        const {
          asyncTick,
          onProgress,
          stateBytes: _stateBytes,
          save,
          restore,
          nextTick,
          total,
        } = checkOpts({ asyncTick: 10 }, opts);
        anumber(asyncTick, 'asyncTick');
        anumber(total, 'total');
        progressTotal = total;
        for (const [k, v] of Object.entries({ onProgress, save, restore, nextTick })) {
          if (v !== undefined && typeof v !== 'function')
            throw new Error(`${k} must be a function`);
        }
        if (_stateBytes !== undefined) anumber(_stateBytes, 'stateBytes');
        if (_stateBytes !== undefined) stateBytes = _stateBytes;
        if ((save !== undefined || restore !== undefined) && !stateBytes)
          throw new Error('stateBytes must be a positive integer when save/restore is used');
        if (save !== undefined) onSave = save;
        if (restore !== undefined) onRestore = restore;
        if (nextTick !== undefined) onNextTick = nextTick;
        let ts = Date.now();
        const needReturn = () => {
          // Date.now() is not monotonic, so in case if clock goes backwards we return control too
          const diff = Date.now() - ts;
          if (diff >= 0 && diff < asyncTick) return false;
          ts += diff;
          return true;
        };
        // Invoke callback if progress changes from 10.01 to 10.02
        // Allows to draw smooth progress bar on up to 8K screen
        const callbackPer = Math.max(Math.floor(progressTotal / 10000), 1);
        let progress = (inc: number = 1) => {
          done += inc;
          return needReturn();
        };
        if (onProgress) {
          progress = (inc: number = 1) => {
            done += inc;
            if (onProgress && (!(done % callbackPer) || done === total))
              progressCall(onProgress, total ? done / total : 1);
            return needReturn();
          };
        }
        return progress;
      },
    };
  };
  const res = (...args: T) => {
    if (progressDepth) throw new Error(progressError);
    let setupDone = false;
    let progressTotal = -1;
    let done = 0;
    const setup = ((opts: AsyncOpts) => {
      const rawOpts = opts as AsyncOpts;
      if (setupDone) throw new Error('setup already called');
      setupDone = true;
      anumber(rawOpts.total, 'total');
      progressTotal = rawOpts.total;
      const onProgress = rawOpts.onProgress;
      if (onProgress !== undefined && typeof onProgress !== 'function')
        throw new Error('onProgress must be a function');
      if (!onProgress) {
        return (inc: number = 1) => {
          done += inc;
          return false;
        };
      }
      const callbackPer = Math.max(Math.floor(progressTotal / 10000), 1);
      return (inc: number = 1) => {
        done += inc;
        // Keep zero-total sync progress aligned with the async path for empty-input callers.
        if (!(done % callbackPer) || done === progressTotal)
          progressCall(onProgress, progressTotal ? done / progressTotal : 1);
        return false;
      };
    }) as AsyncSetupMode;
    setup.isAsync = false;
    const g = cb(setup, ...args);
    let r = g.next();
    while (!r.done) r = g.next();
    if (progressTotal >= 0 && done !== progressTotal)
      throw new Error(`done (${done}) < progressTotal(${progressTotal})`);
    return r.value;
  };
  res.async = async (...args: T) => {
    if (progressDepth) throw new Error(progressError);
    const { setup, save, restore, cleanup, onEnd, nextTick } = genSetup();
    const setupMode = setup as AsyncSetupMode;
    setupMode.isAsync = true;
    const g = cb(setupMode, ...args);
    try {
      let r = g.next();
      while (!r.done) {
        save();
        try {
          await nextTick();
        } catch (error) {
          // Give the suspended generator a chance to release its private buffers.
          g.return(undefined as R);
          throw error;
        }
        restore();
        r = g.next();
      }
      onEnd();
      return r.value;
    } finally {
      cleanup();
    }
  };
  return res;
}
