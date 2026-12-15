/**
 * Abstract logic for hashes.
 * @module
 */
import { aobject, copyBytes, copyFast, mkAsync, type AsyncSetup } from './_utils.ts';
import {
  abytes,
  anumber,
  isBytes,
  overlapBytes,
  type AsyncRunOpts,
  type Asyncify,
} from './utils.ts';

export type HashMod = {
  digest?(
    length: number,
    maxBlocks: number,
    blockLen: number,
    suffix: number,
    outBlocks: number,
    maxOutBlocks: number,
    outBlockLen: number
  ): void;
  readonly segments: {
    readonly buffer: Uint8Array; // no need to copy on streaming mode
    readonly 'state.state_chunks': ReadonlyArray<Uint8Array>; // actual state for iv
    // Should contain everything needed to export/import and restart a streaming hash.
    readonly state: Uint8Array;
    readonly state_chunks: ReadonlyArray<Uint8Array>; // chunks == batch
  };
  reset(
    batchPos: number,
    batchCnt: number,
    maxWritten: number,
    blockLen: number,
    maxBlocks: number
  ): void; // resets all internal buffers
  // - pad remainder of block
  // - returns amount of "padding" blocks to process
  // - left = how much empty space in last block
  // NOTE: cannot batch here (returns value)
  padding(
    batchPos: number,
    take: number,
    maxBlocks: number,
    left: number,
    blockLen: number,
    suffix: number
  ): number;
  // proceesses N blocks of size blockLen
  // left = how much empty space in last block (blockLen-lastBlockSize)
  // - reads to buffer
  // - blocks can be less than chunks! (streaming mode).
  // - only last block can be non-full by construction
  // - no blocks can be processed after call with isLast
  processBlocks(
    batchPos: number,
    batchCnt: number,
    blocks: number,
    maxBlocks: number,
    blockLen: number,
    isLast: number,
    left: number,
    padBlocks: number,
    bufOff?: number
  ): void;
  processBlocks_start?(
    batchPos: number,
    batchCnt: number,
    blocks: number,
    maxBlocks: number,
    blockLen: number,
    isLast: number,
    left: number,
    padBlocks: number,
    bufOff: number
  ): number;
  _worker_join?(mask: number): void;
  // NOTE: outBlockLen is not neccesarily same as blockLen!
  // - writes to buffer
  // - if not isLast we can expect user to ask for more blocks later.
  processOutBlocks(
    batchPos: number,
    batchCnt: number,
    blocks: number,
    maxBlocks: number,
    outBlockLen: number,
    isLast: number
  ): void;
};

/** Hash algorithm definition shared by all runtime/target wrappers. */
export type HashDef<Mod extends HashMod, Opts = undefined> = {
  /** Optional domain-separation suffix byte applied before the shared padding path. */
  suffix?: number;
  /** Preferred chunk count for batch helpers. */
  chunks?: number; // = 16
  /** Compression/input block size in bytes. */
  blockLen: number;
  /** Output block size in bytes when it differs from {@link blockLen}. */
  outputBlockLen?: number;
  /** Default digest length in bytes. */
  outputLen: number;
  /** Optional 1-block zero-state-touching fast-path max message length in bytes. */
  shortMaxLen?: number;
  /** Whether the hash supports variable-length XOF output. */
  canXOF?: boolean;
  /** Digest length is part of the initial state and cannot change at finalization. */
  lengthInInit?: boolean;
  /** Whether single-message hashing already parallelizes internally across threads (e.g. BLAKE3 tree). */
  treeParallel?: boolean;
  /** Optional ASN.1 object identifier for fixed-output hash variants. */
  oid?: Uint8Array;
  /**
   * Initialize state and optionally override block count or effective output length.
   * @param batchPos - batch slot being initialized.
   * @param maxBlocks - maximum number of blocks available in the shared buffers.
   * @param mod - backend hash module implementation for this batch slot.
   * @param hash - public hash helper being configured.
   * @param opts - merged hash and output options for this initialization; see {@link MergeOpts}.
   * @returns Optional overrides for preloaded block count or effective digest length.
   */
  init?: (
    batchPos: number,
    maxBlocks: number,
    mod: Mod,
    hash: HashInstance<Opts>,
    opts: MergeOpts<Opts, OutputOpts>,
    last?: boolean
    // We can use HashOpts via `this`.
  ) => void | { blocks?: number; outputLen?: number };
};
/*
Since we finally can do zero-alloc hashes, we should expose nice zero-alloc API for them:
- we write to user provided buffer at user provided position
- user provided buffer can be bigger than required length, but not less
- user may ask for less output from non-xof hashes
  (if hash is used for consistency checks instead of cryptography)
- out.length >= outPos+dkLen?
*/
/** Shared output-buffer options for one-shot and streaming hash APIs. */
export type OutputOpts = {
  /** Optional destination buffer to write the digest or XOF output into. */
  out?: Uint8Array;
  /** Starting offset inside {@link out}. */
  outPos?: number;
  /** Requested digest length in bytes. */
  dkLen?: number; // outLen, but compat with old API.
};
/** Input accepted by `hash.stream()`. */
export type HashStreamInput = ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>;
/** Options accepted by `hash.stream()`. */
export type HashStreamOpts = OutputOpts & {
  /** Optional signal used to cancel stream consumption and wipe internal hash state. */
  signal?: AbortSignal;
};
/** Options accepted by `parallel`, including caller-owned per-lane output views. */
export type HashParallelOpts = Omit<OutputOpts, 'out'> & {
  /** Optional flat output buffer or one disjoint, exact-size destination view per lane. */
  out?: Uint8Array | Uint8Array[];
};
type ParallelOutput = {
  dkLen: number;
  out: Uint8Array[];
};
const checkParallelOutput = <Opts>(
  opts: Opts & HashParallelOpts,
  messages: Uint8Array[],
  outputLen: number,
  canXOF?: boolean
): ParallelOutput & { defer: boolean } => {
  const count = messages.length;
  const raw = (isBytes(opts) ? {} : opts || {}) as HashParallelOpts;
  const length = Object.hasOwn(raw, 'dkLen') ? raw.dkLen : undefined;
  const rawOut = Object.hasOwn(raw, 'out') ? raw.out : undefined;
  const rawOutPos = Object.hasOwn(raw, 'outPos') ? raw.outPos : undefined;
  if (length !== undefined) anumber(length, 'opts.dkLen');
  if (rawOutPos !== undefined) anumber(rawOutPos, 'opts.outPos');
  const dkLen = length === undefined ? outputLen : length;
  if (!canXOF && dkLen > outputLen)
    throw new RangeError(`"opts.dkLen" expected <= ${outputLen}, got ${dkLen}`);
  if (Array.isArray(rawOut)) {
    if (rawOutPos !== undefined && rawOutPos !== 0)
      throw new Error('outPos is not supported with output view arrays');
    if (rawOut.length !== count)
      throw new RangeError('output array length must match messages length');
    for (let i = 0; i < count; i++) abytes(rawOut[i], dkLen, 'output');
    return { dkLen, out: rawOut, defer: deferParallelOutput(messages, opts, rawOut) };
  }
  if (rawOut !== undefined) abytes(rawOut, undefined, 'output');
  const out = rawOut || new Uint8Array(dkLen * count);
  const outPos = rawOutPos === undefined ? 0 : rawOutPos;
  if (outPos < 0 || outPos + dkLen * count > out.length)
    throw new RangeError('out/outPos too small');
  const slices: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    const pos = outPos + i * dkLen;
    slices.push(out.subarray(pos, pos + dkLen));
  }
  const defer =
    !!rawOut && deferParallelOutput(messages, opts, out.subarray(outPos, outPos + dkLen * count));
  return { dkLen, out: slices, defer };
};

// Groups can finish before later inputs are read. Threaded BLAKE3 can even emit
// one lane at a time. Defer writes if a destination shares storage with a message
// or with initialization bytes that will be read again for the next group.
function deferParallelOutput(
  messages: Uint8Array[],
  opts: HashParallelOpts & {
    key?: Uint8Array;
    context?: Uint8Array;
    salt?: Uint8Array;
    personalization?: Uint8Array;
  },
  out: Uint8Array | Uint8Array[]
): boolean {
  if (messages.length < 2) return false;
  const params: Uint8Array[] = [];
  for (const k of ['key', 'context', 'salt', 'personalization'] as const) {
    const value = Object.hasOwn(opts, k) ? opts[k] : undefined;
    if (isBytes(value)) params.push(value);
  }
  if (!Array.isArray(out))
    return messages.some((m) => overlapBytes(m, out)) || params.some((p) => overlapBytes(p, out));
  const byBuffer = new Map<ArrayBufferLike, Uint8Array[]>();
  for (const view of out) {
    const group = byBuffer.get(view.buffer);
    if (group) group.push(view);
    else byBuffer.set(view.buffer, [view]);
  }
  for (const group of byBuffer.values()) {
    if (group.length < 2) continue;
    group.sort((a, b) => a.byteOffset - b.byteOffset);
    for (let i = 1; i < group.length; i++)
      if (overlapBytes(group[i - 1], group[i])) throw new RangeError('output views overlap');
  }
  return messages.some((m) => byBuffer.has(m.buffer)) || params.some((p) => byBuffer.has(p.buffer));
}

type CreateOutputOpts = Pick<OutputOpts, 'dkLen'>;
type CreateOpts<Opts> = MergeOpts<Opts, CreateOutputOpts>;

/** Streaming hash instance returned by {@link HashInstance.create}. */
export type HashStream<Opts> = {
  // streaming mode
  /** Input block size in bytes for the underlying hash. */
  blockLen: number;
  /** Current digest length in bytes, including `create()` digest-length overrides. */
  outputLen: number;
  /** Whether this stream supports variable-length XOF output via xof()/xofInto(). */
  canXOF: boolean;
  /** Absorb more message bytes into the stream and return the same stream. */
  update(msg: Uint8Array): HashStream<Opts>; // this, but without weird recursive types
  // finish(): void;
  /**
   * Finalize the stream and return the digest bytes.
   * @param opts - optional {@link OutputOpts} controlling digest length or destination buffer.
   * @returns Digest bytes.
   */
  digest(opts?: OutputOpts): Uint8Array;
  /** Wipe internal state and make the stream unusable. */
  destroy(): void;
  /**
   * Finalize the stream and return variable-length XOF output.
   * @param bytes - number of XOF bytes to return.
   * @param opts - optional {@link OutputOpts} controlling output length or destination buffer.
   * @returns XOF output bytes.
   */
  xof(bytes: number, opts?: OutputOpts): Uint8Array;
  // clone
  /** Copy the current stream state into another stream or a freshly created clone target. */
  _cloneInto(to?: HashStream<Opts>): HashStream<Opts>;
  /** Clone the current stream state. */
  clone(): HashStream<Opts>;
  // Fixed-size in-place digest: writes only the digest prefix and returns nothing.
  /**
   * Finalize the stream and write the fixed-size digest into `buf`.
   * @param buf - destination buffer for the digest bytes.
   */
  digestInto(buf: Uint8Array): void;
  // Variable-size XOF output: fills the whole destination buffer and returns it back.
  /**
   * Finalize the stream and fill `buf` with XOF output.
   * @param buf - destination buffer for XOF output.
   * @returns The filled destination buffer.
   */
  xofInto(buf: Uint8Array): Uint8Array;
};

type MergeOpts<Opts, Out> = [Opts] extends [undefined] ? Out : Opts & Out;

/** One-shot hash helper plus streaming constructor and metadata. */
export type HashInstance<Opts> = Asyncify<
  (msg: Uint8Array, opts?: MergeOpts<Opts, OutputOpts>) => Uint8Array
> & {
  // process multiple messages without concatBytes
  chunks: Asyncify<(chunks: Uint8Array[], opts?: MergeOpts<Opts, OutputOpts>) => Uint8Array>;
  parallel: Asyncify<
    (chunks: Uint8Array[], opts?: MergeOpts<Opts, HashParallelOpts>) => Uint8Array[]
  >;
  /**
   * Incrementally hash a Web `ReadableStream<Uint8Array>` or `AsyncIterable<Uint8Array>`.
   * @param input - byte stream or async iterable of `Uint8Array` chunks.
   * @param opts - optional hash, output, and cancellation ({@link HashStreamOpts}) options.
   * @returns Promise resolving to the digest bytes.
   */
  stream: (input: HashStreamInput, opts?: MergeOpts<Opts, HashStreamOpts>) => Promise<Uint8Array>;
  // create() feeds initHash(), so dkLen must be valid before update().
  create: (opts?: CreateOpts<Opts>) => HashStream<Opts>;
  getPlatform: () => string | undefined;
  blockLen: number;
  outputLen: number;
  // Whether this hash surface supports variable-length XOF output.
  canXOF: boolean;
  oid?: Uint8Array;
};

export const EMPTY_HASH_OPTS: Readonly<Record<string, never>> = /* @__PURE__ */ Object.freeze({});

export type Pbkdf2FastFn = (
  ipadState: Uint8Array,
  opadState: Uint8Array,
  u: Uint8Array,
  t: Uint8Array,
  iters: number
) => void;
const pbkdf2FastMap = /* @__PURE__ */ new WeakMap<object, () => Pbkdf2FastFn | undefined>();
export function getPbkdf2Fast(hash: object): Pbkdf2FastFn | undefined {
  return pbkdf2FastMap.get(hash)?.();
}
const pbkdf2StateMap = /* @__PURE__ */ new WeakMap<object, () => Uint8Array>();
export function getPbkdf2State(stream: object): Uint8Array | undefined {
  return pbkdf2StateMap.get(stream)?.();
}

const abortReason = (signal: AbortSignal): unknown =>
  signal.reason !== undefined
    ? signal.reason
    : typeof DOMException === 'function'
      ? new DOMException('The operation was aborted.', 'AbortError')
      : new Error('The operation was aborted.');

const checkSignal = (signal: unknown): AbortSignal | undefined => {
  if (signal === undefined) return undefined;
  if (
    typeof signal !== 'object' ||
    signal === null ||
    typeof (signal as AbortSignal).aborted !== 'boolean' ||
    typeof (signal as AbortSignal).addEventListener !== 'function' ||
    typeof (signal as AbortSignal).removeEventListener !== 'function'
  ) {
    throw new TypeError('"opts.signal" expected AbortSignal');
  }
  return signal as AbortSignal;
};

const checkStreamOutput = (opts: OutputOpts, outputLen: number, canXOF?: boolean): OutputOpts => {
  const outOpts: OutputOpts = {};
  const dkLen = Object.hasOwn(opts, 'dkLen') ? opts.dkLen : undefined;
  const out = Object.hasOwn(opts, 'out') ? opts.out : undefined;
  const outPos = Object.hasOwn(opts, 'outPos') ? opts.outPos : undefined;
  if (dkLen !== undefined) {
    anumber(dkLen, 'opts.dkLen');
    if (!canXOF && dkLen > outputLen)
      throw new RangeError(`"opts.dkLen" expected <= ${outputLen}, got ${dkLen}`);
    outOpts.dkLen = dkLen;
  }
  if (outPos !== undefined) {
    anumber(outPos, 'opts.outPos');
    outOpts.outPos = outPos;
  }
  if (out !== undefined) {
    abytes(out, undefined, 'output');
    const len = dkLen === undefined ? outputLen : dkLen;
    const pos = outPos === undefined ? 0 : outPos;
    if (pos + len > out.length) throw new RangeError('out/outPos too small');
    outOpts.out = out;
  } else if (outPos !== undefined && outPos > 0) {
    throw new RangeError('out/outPos too small');
  }
  return outOpts;
};

async function streamHash<Opts>(
  create: (opts?: CreateOpts<Opts>) => HashStream<Opts>,
  outputLen: number,
  canXOF: boolean | undefined,
  input: HashStreamInput,
  opts?: MergeOpts<Opts, HashStreamOpts>
): Promise<Uint8Array> {
  if (typeof input !== 'object' || input === null)
    throw new TypeError('expected ReadableStream or AsyncIterable');
  const isReadable = typeof (input as ReadableStream<Uint8Array>).getReader === 'function';
  const isAsyncIterable =
    !isReadable && typeof (input as AsyncIterable<Uint8Array>)[Symbol.asyncIterator] === 'function';
  if (!isReadable && !isAsyncIterable)
    throw new TypeError('expected ReadableStream or AsyncIterable');

  const raw =
    opts === undefined || isBytes(opts)
      ? ({} as HashStreamOpts)
      : aobject<HashStreamOpts>(opts, 'opts');
  const signal = checkSignal(Object.hasOwn(raw, 'signal') ? raw.signal : undefined);
  const digestOpts = checkStreamOutput(raw, outputLen, canXOF);
  if (signal?.aborted) throw abortReason(signal);

  const h = create(opts as CreateOpts<Opts>);
  let onAbort: (() => void) | undefined;
  let abortPromise: Promise<never> | undefined;
  if (signal) {
    abortPromise = new Promise<never>((_, reject) => {
      onAbort = () => reject(abortReason(signal));
      signal.addEventListener('abort', onAbort, { once: true });
    });
    // Prevent unhandled rejection if abort fires after a stream error already won the race.
    abortPromise.catch(() => {});
  }

  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let iterator: AsyncIterator<Uint8Array> | undefined;
  let finished = false;
  let sourceErrored = false;
  let abortedDuringRead = false;
  let cancelReason: unknown;

  try {
    if (isReadable) {
      reader = (input as ReadableStream<Uint8Array>).getReader();
      while (true) {
        if (signal?.aborted) {
          cancelReason = abortReason(signal);
          throw cancelReason;
        }
        let res: ReadableStreamReadResult<Uint8Array>;
        try {
          const next = reader.read();
          if (abortPromise) next.catch(() => {});
          res = await (abortPromise ? Promise.race([next, abortPromise]) : next);
        } catch (err) {
          if (signal?.aborted) {
            abortedDuringRead = true;
            cancelReason = err;
          } else {
            sourceErrored = true;
          }
          throw err;
        }
        if (res.done) {
          finished = true;
          break;
        }
        if (signal?.aborted) {
          cancelReason = abortReason(signal);
          throw cancelReason;
        }
        h.update(res.value);
      }
    } else {
      iterator = (input as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]();
      while (true) {
        if (signal?.aborted) {
          cancelReason = abortReason(signal);
          throw cancelReason;
        }
        let res: IteratorResult<Uint8Array>;
        try {
          const next = Promise.resolve(iterator.next());
          if (abortPromise) next.catch(() => {});
          res = await (abortPromise ? Promise.race([next, abortPromise]) : next);
        } catch (err) {
          if (signal?.aborted) {
            abortedDuringRead = true;
            cancelReason = err;
          } else {
            sourceErrored = true;
          }
          throw err;
        }
        if (res.done) {
          finished = true;
          break;
        }
        if (signal?.aborted) {
          cancelReason = abortReason(signal);
          throw cancelReason;
        }
        h.update(res.value);
      }
    }
    if (signal?.aborted) {
      cancelReason = abortReason(signal);
      throw cancelReason;
    }
    return h.digest(digestOpts);
  } catch (err) {
    if (cancelReason === undefined) cancelReason = err;
    throw err;
  } finally {
    if (signal && onAbort) signal.removeEventListener('abort', onAbort);
    // Wipe internal hash state synchronously before awaiting any async stream cleanup.
    h.destroy();
    if (reader) {
      if (!finished && !sourceErrored) {
        try {
          await reader.cancel(cancelReason);
        } catch {
          // Preserve the original abort/validation error.
        }
      }
      try {
        reader.releaseLock();
      } catch {
        // Ignore if already released/closed.
      }
    } else if (iterator && !finished && !sourceErrored && typeof iterator.return === 'function') {
      try {
        const ret = Promise.resolve(iterator.return());
        if (abortedDuringRead) ret.catch(() => {});
        else await ret;
      } catch {
        // Preserve the original abort/validation error.
      }
    }
  }
}

// Universal generic wrapper
export function mkHash<Mod extends HashMod, Opts>(
  modFn: () => Mod,
  def_: HashDef<Mod, Opts>,
  platform?: string
): HashInstance<Opts> {
  const def = def_ as HashDef<Mod, Opts>;
  const { outputLen, blockLen, suffix = 0, init, canXOF, oid } = def;
  const outBlockLen = def.outputBlockLen ? def.outputBlockLen : def.outputLen;
  let hashImpl: (msg: Uint8Array, opts?: MergeOpts<Opts, OutputOpts>) => Uint8Array;
  let hashAsyncImpl: (
    msg: Uint8Array,
    opts?: MergeOpts<Opts, OutputOpts> & AsyncRunOpts
  ) => Promise<Uint8Array>;
  let chunksImpl: (parts: Uint8Array[], opts?: Opts & OutputOpts) => Uint8Array;
  let chunksAsyncImpl: (
    parts: Uint8Array[],
    opts?: Opts & OutputOpts & AsyncRunOpts
  ) => Promise<Uint8Array>;
  let parallelImpl: (chunks: Uint8Array[], opts?: Opts & HashParallelOpts) => Uint8Array[];
  let parallelAsyncImpl: (
    chunks: Uint8Array[],
    opts?: Opts & HashParallelOpts & AsyncRunOpts
  ) => Promise<Uint8Array[]>;
  let createImpl: (opts?: CreateOpts<Opts>) => HashStream<Opts>;
  let pbkdf2ChunkImpl: Pbkdf2FastFn | undefined;
  let inited = false;
  function lazyInit() {
    if (inited) throw new Error('second lazyInit call');
    const mod = modFn();
    inited = true;
    const { processBlocks, processBlocks_start, _worker_join, processOutBlocks, padding, reset } =
      mod;
    const BUFFER: Uint8Array = mod.segments.buffer;
    const BUF32 = new Int32Array(BUFFER.buffer, BUFFER.byteOffset, BUFFER.byteLength >>> 2);
    const digest = BUFFER.subarray(0, outputLen);
    const isWasm = platform === 'wasm' || platform === 'wasm_threads';
    const shortMaxLen = def.shortMaxLen || 0;
    const digestShort:
      ((len: number, blockLen: number, suffix: number, outWords64: number) => void) | undefined =
      isWasm && shortMaxLen && typeof (mod as any).digestShort === 'function'
        ? (mod as any).digestShort
        : undefined;
    const outWords64 = Math.ceil(outputLen / 8);
    const wipeWords32 = outWords64 * 2;
    const STATE: Uint8Array = mod.segments.state_chunks[0];
    const STATE_CHUNKS: ReadonlyArray<Uint8Array> = mod.segments.state_chunks;
    const maxBlocks = Math.floor(BUFFER.length / blockLen);
    const chunks = maxBlocks - 2; // 2 for padding
    const maxOutBlocks = Math.floor(BUFFER.length / outBlockLen);
    const outputBlocks = Math.ceil(outputLen / outBlockLen);
    if (
      typeof (mod as any).pbkdf2Chunk === 'function' &&
      ((blockLen === 64 && outputLen === 32) || (isWasm && blockLen === 128 && outputLen === 64))
    ) {
      const state0 = (mod.segments as any)['state.state_chunks'][0] as Uint8Array;
      const stateOff = state0.byteOffset - STATE.byteOffset;
      const pbkdf2Fn = (mod as any).pbkdf2Chunk as (iters: number) => void;
      const uBuf = BUFFER.subarray(0, outputLen);
      const tBuf = BUFFER.subarray(outputLen, 2 * outputLen);
      const opadBuf = BUFFER.subarray(blockLen, blockLen + outputLen);
      pbkdf2ChunkImpl = (ipadExport, opadExport, u, t, iters) => {
        state0.set(ipadExport.subarray(stateOff, stateOff + outputLen));
        opadBuf.set(opadExport.subarray(stateOff, stateOff + outputLen));
        uBuf.set(u);
        tBuf.set(t);
        try {
          pbkdf2Fn(iters);
          u.set(uBuf);
          t.set(tBuf);
        } finally {
          reset(0, 1, blockLen + outputLen, outBlockLen, maxOutBlocks);
        }
      };
    }
    const parallelChunks = Math.min(
      STATE_CHUNKS.length,
      Math.floor(BUFFER.length / (blockLen * 3)), // At least 3 input blocks (for padding).
      maxOutBlocks
    );
    if (parallelChunks < 1) throw new Error('wrong chunks');

    function initialize(max: number, opts: MergeOpts<Opts, OutputOpts>, last = false) {
      try {
        return init?.(0, max, mod, hash, opts, last);
      } catch (error) {
        // Initialization can preload a key before rejecting a later option.
        reset(0, 1, BUFFER.length, outBlockLen, maxOutBlocks);
        throw error;
      }
    }
    function initHash(opts: MergeOpts<Opts, OutputOpts>, last = false) {
      const rawOpts = opts as MergeOpts<Opts, OutputOpts>;
      const length = Object.hasOwn(rawOpts, 'dkLen') ? rawOpts.dkLen : undefined;
      let blocks = 0;
      let streamOutputLen = outputLen;
      if (length !== undefined) {
        anumber(length, 'opts.dkLen');
        streamOutputLen = length;
        if (!canXOF && streamOutputLen > outputLen)
          throw new RangeError(`"opts.dkLen" expected <= ${outputLen}, got ${streamOutputLen}`);
      }
      if (init) {
        const i = initialize(maxBlocks, rawOpts, last);
        if (i && i.blocks !== undefined) blocks = i.blocks;
        if (i && i.outputLen !== undefined) streamOutputLen = i.outputLen;
      }
      return { blocks, outputLen: streamOutputLen };
    }
    //  reset(0, 1);
    function processMessage(msg: Uint8Array, blocks: number) {
      // Preloaded blocks from init(): e.g., keyed BLAKE2 writes key||zeros into BUFFER
      // Invariant: these are full blocks, already in BUFFER, and must *not* be treated as 'last'.
      if (blocks > 0) {
        if (msg.length === 0) {
          const padBlocks = padding(0, blocks * blockLen, maxBlocks, 0, blockLen, suffix);
          processBlocks(0, 1, blocks + padBlocks, maxBlocks, blockLen, 1, 0, padBlocks, 0);
          return;
        }
        processBlocks(0, 1, blocks, maxBlocks, blockLen, 0, 0, 0, 0);
      }
      let pos = 0;
      do {
        const take = Math.min(msg.length - pos, chunks * blockLen);
        copyFast(BUFFER, 0, msg, pos, take);
        const isLast = pos + take == msg.length;
        // How many full/partial blocks do we have here? Can be zero.
        let blocks = Math.ceil(take / blockLen);
        // now, we need position where we add padding? take?
        // How much space remains? blockLen-rem, except rem=0.
        const left = blocks * blockLen - take;
        let padBlocks = 0;
        if (isLast) {
          // suffix for sha3, nothing for others
          padBlocks = padding(0, take, maxBlocks, left, blockLen, suffix);
          blocks += padBlocks;
        }
        processBlocks(0, 1, blocks, maxBlocks, blockLen, isLast ? 1 : 0, left, padBlocks, 0);
        pos += take;
      } while (pos < msg.length); // no extra final take=0 pass
    }
    function processMessages(parts: Uint8Array[], blocks: number) {
      // TODO: cleanup, garbage.
      const cap = (chunks * blockLen) | 0; // max bytes per batch
      // total length to keep isLast identical to single-buffer path
      let totalLen = 0;
      for (let k = 0; k < parts.length; k++) totalLen += parts[k].length;
      // Preloaded blocks from init():
      // those are full blocks, already in BUFFER, and must NOT be treated as 'last'.
      if (blocks > 0) {
        if (totalLen === 0) {
          const padBlocks = padding(0, blocks * blockLen, maxBlocks, 0, blockLen, suffix);
          processBlocks(0, 1, blocks + padBlocks, maxBlocks, blockLen, 1, 0, padBlocks, 0);
          return;
        }
        processBlocks(0, 1, blocks, maxBlocks, blockLen, 0, 0, 0, 0);
      }
      let pos = 0; // global position in virtual concatenation
      let idx = 0; // which part
      let off = 0; // offset within current part
      do {
        const take = Math.min(totalLen - pos, cap) | 0;
        // fill BUFFER[0..take) from parts[idx..] without concat
        let written = 0;
        while (written < take) {
          const cur = parts[idx];
          const rem = cur.length - off;
          const n = take - written < rem ? take - written : rem;
          copyFast(BUFFER, written, cur, off, n);
          written += n;
          off += n;
          if (off === cur.length) {
            idx++;
            off = 0;
          }
        }

        const isLast = pos + take === totalLen;
        let blocks = Math.ceil(take / blockLen) | 0;
        const left = (blocks * blockLen - take) | 0;
        let padBlocks = 0;
        if (isLast) {
          padBlocks = padding(0, take, maxBlocks, left, blockLen, suffix) | 0;
          blocks = (blocks + padBlocks) | 0;
        }
        processBlocks(0, 1, blocks, maxBlocks, blockLen, isLast ? 1 : 0, left, padBlocks, 0);
        pos += take;
      } while (pos < totalLen);
      return;
    }
    // same as processMessage but with chunkPos.
    function processMessageParallel(
      msg: Uint8Array[],
      chunkPos: number,
      chunkLen: number,
      blocks: number,
      maxBlocks: number
    ) {
      const chunks = maxBlocks - 2;
      if (chunks < 1) throw new Error('wrong chunks');
      const totalLen = msg[chunkPos].length;
      // Caller validates per-group size equality before touching module state.
      if (blocks > 0) {
        if (totalLen === 0) {
          // No more message input: do a normal finalization over an empty tail.
          // Keep 'left' consistent with the wrapper contract for take=0: left=0.
          const padBlocks = padding(0, blocks * blockLen, maxBlocks, 0, blockLen, suffix);
          for (let j = 1; j < chunkLen; j++) {
            const pb2 = padding(j, blocks * blockLen, maxBlocks, 0, blockLen, suffix);
            if (pb2 !== padBlocks) throw new Error('different padding across batch');
          }
          processBlocks(0, chunkLen, blocks + padBlocks, maxBlocks, blockLen, 1, 0, padBlocks, 0);
          return;
        }
        processBlocks(0, chunkLen, blocks, maxBlocks, blockLen, 0, 0, 0, 0);
      }
      const halfMax = maxBlocks >> 1;
      const halfChunks = halfMax - 2;
      const halfBytes = halfChunks * blockLen;
      if (
        processBlocks_start &&
        _worker_join &&
        chunkLen > 1 &&
        halfChunks >= 1 &&
        totalLen > halfBytes
      ) {
        let pos = 0;
        let inFlight = 0;
        let curHalf = 0;
        try {
          while (pos < totalLen) {
            const rem = totalLen - pos;
            if (rem > halfBytes) {
              const bufBlockOff = curHalf * halfMax;
              const bufByteOff = bufBlockOff * blockLen;
              for (let i = 0; i < chunkLen; i++) {
                copyFast(
                  BUFFER,
                  i * maxBlocks * blockLen + bufByteOff,
                  msg[chunkPos + i],
                  pos,
                  halfBytes
                );
              }
              if (inFlight) {
                _worker_join(inFlight);
                inFlight = 0;
              }
              inFlight = processBlocks_start(
                0,
                chunkLen,
                halfChunks,
                maxBlocks,
                blockLen,
                0,
                0,
                0,
                bufBlockOff
              );
              pos += halfBytes;
              curHalf ^= 1;
            } else {
              // Final chunk uses Half 0 (bufOff=0) for padding(); join first if workers hold Half 0.
              if (curHalf === 1 && inFlight) {
                _worker_join(inFlight);
                inFlight = 0;
              }
              const take = rem;
              for (let i = 0; i < chunkLen; i++) {
                copyFast(BUFFER, i * maxBlocks * blockLen, msg[chunkPos + i], pos, take);
              }
              // Join before padding() because padding reads per-lane byte counters updated by workers.
              if (inFlight) {
                _worker_join(inFlight);
                inFlight = 0;
              }
              let blocks = Math.ceil(take / blockLen);
              const left = blocks * blockLen - take;
              const padBlocks = padding(0, take, maxBlocks, left, blockLen, suffix);
              for (let j = 1; j < chunkLen; j++) {
                const pb2 = padding(j, take, maxBlocks, left, blockLen, suffix);
                if (pb2 !== padBlocks) throw new Error('parallel batch: different padding');
              }
              blocks += padBlocks;
              processBlocks(0, chunkLen, blocks, maxBlocks, blockLen, 1, left, padBlocks, 0);
              pos += take;
            }
          }
        } finally {
          if (inFlight) _worker_join(inFlight);
        }
        return;
      }
      let pos = 0;
      do {
        const take = Math.min(totalLen - pos, chunks * blockLen);
        for (let i = 0; i < chunkLen; i++) {
          copyFast(BUFFER, i * maxBlocks * blockLen, msg[chunkPos + i], pos, take);
        }
        const isLast = pos + take == totalLen;
        // How many full/partial blocks do we have here? Can be zero.
        let blocks = Math.ceil(take / blockLen);
        // How much space remains? blockLen-rem, except rem=0.
        const left = blocks * blockLen - take;
        let padBlocks = 0;
        if (isLast) {
          // suffix for sha3, nothing for others
          padBlocks = padding(0, take, maxBlocks, left, blockLen, suffix);
          for (let j = 1; j < chunkLen; j++) {
            const pb2 = padding(j, take, maxBlocks, left, blockLen, suffix);
            if (pb2 !== padBlocks) throw new Error('parallel batch: different padding');
          }
          blocks += padBlocks;
        }
        processBlocks(0, chunkLen, blocks, maxBlocks, blockLen, isLast ? 1 : 0, left, padBlocks, 0);
        pos += take;
      } while (pos < totalLen); // no extra final take=0 pass
      return;
    }

    function checkOutputOpts(
      o = {} as OutputOpts,
      bytes?: number,
      defaultLen: number = outputLen
    ): { dkLen: number; out: Uint8Array; outPos: number } {
      const raw = o as OutputOpts;
      const length = Object.hasOwn(raw, 'dkLen') ? raw.dkLen : undefined;
      const rawOut = Object.hasOwn(raw, 'out') ? raw.out : undefined;
      const rawOutPos = Object.hasOwn(raw, 'outPos') ? raw.outPos : undefined;
      if (length !== undefined) anumber(length, 'opts.dkLen');
      if (rawOutPos !== undefined) anumber(rawOutPos, 'opts.outPos');
      if (rawOut !== undefined) abytes(rawOut, undefined, 'output');
      if (bytes !== undefined) anumber(bytes, 'xof.bytes');
      const dkLen = bytes !== undefined ? bytes : length === undefined ? defaultLen : length;
      // Old awasm hash output opts intentionally allow requesting a shorter fixed digest, but
      // must reject oversize lengths instead of silently clamping or zero-extending the tail.
      if (!canXOF && dkLen > outputLen)
        throw new RangeError(`"opts.dkLen" expected <= ${outputLen}, got ${dkLen}`);
      const out = rawOut || new Uint8Array(dkLen);
      const outPos = rawOutPos === undefined ? 0 : rawOutPos;
      if (outPos < 0 || outPos + dkLen > out.length) throw new RangeError('out/outPos too small');
      return { dkLen, out: out as Uint8Array, outPos } as {
        dkLen: number;
        out: Uint8Array;
        outPos: number;
      };
    }
    function processOutput(
      o = {} as OutputOpts,
      checked: ReturnType<typeof checkOutputOpts> = checkOutputOpts(o)
    ): { maxWritten: number; out: Uint8Array } {
      const { dkLen, out, outPos } = checked as ReturnType<typeof checkOutputOpts>;
      const batch = Math.min(chunks, maxOutBlocks);
      const blocksTotal = Math.ceil(dkLen / outBlockLen);
      let produced = 0,
        blocksLeft = blocksTotal;
      let maxWritten = 0;
      while (blocksLeft > 0) {
        const takeBlocks = blocksLeft > batch ? batch : blocksLeft;
        const isLast = blocksLeft === takeBlocks ? 1 : 0;
        processOutBlocks(0, 1, takeBlocks, maxOutBlocks, outBlockLen, isLast);
        const emitted = takeBlocks * outBlockLen;
        const need = dkLen - produced;
        const takeBytes = need < emitted ? need : emitted;
        copyFast(out, outPos + produced, takeBytes === outputLen ? digest : BUFFER, 0, takeBytes);
        maxWritten = Math.max(maxWritten, takeBytes, takeBlocks * outBlockLen);
        produced += takeBytes;
        blocksLeft -= takeBlocks;
      }
      // NOTE: it would be nice to return slices subarray here, but it is not free!
      return { maxWritten, out } as { maxWritten: number; out: Uint8Array };
    }
    function processOutputParallel(
      chunkLen: number,
      maxOutBlocks: number,
      checked: ParallelOutput,
      outOffset: number
    ): { out: Uint8Array[]; maxWritten: number } {
      const chunks = maxOutBlocks;
      const { dkLen, out } = checked as ParallelOutput;
      let maxWritten = 0;
      const batch = chunks;
      const blocksTotal = Math.ceil(dkLen / outBlockLen);
      let produced = 0,
        blocksLeft = blocksTotal;
      while (blocksLeft > 0) {
        const takeBlocks = blocksLeft > batch ? batch : blocksLeft;
        const isLast = blocksLeft === takeBlocks ? 1 : 0;
        processOutBlocks(0, chunkLen, takeBlocks, maxOutBlocks, outBlockLen, isLast);
        const emitted = takeBlocks * outBlockLen;
        const need = dkLen - produced;
        const takeBytes = need < emitted ? need : emitted;
        for (let i = 0; i < chunkLen; i++) {
          copyFast(out[outOffset + i], produced, BUFFER, i * outBlockLen * maxOutBlocks, takeBytes);
          // Some modules (e.g. blake3) may write full output blocks even when only part is copied out.
          // Track emitted block span for reset() so unread bytes are also zeroized.
          maxWritten = Math.max(maxWritten, takeBytes, emitted);
        }
        produced += takeBytes;
        blocksLeft -= takeBlocks;
      }
      // NOTE: it would be nice to return slices subarray here, but it is not free!
      return { out, maxWritten } as { out: Uint8Array[]; maxWritten: number };
    }
    class StreamHash {
      canXOF: boolean;
      blockLen: number;
      outputLen: number;
      private buf: Uint8Array;
      private pos: number;
      private state: Uint8Array;
      private finished: boolean;
      private destroyed: boolean;
      constructor(opts: any) {
        if (opts.streamBufLen % blockLen || opts.streamBufLen < blockLen)
          throw new Error('wrong streamBufLen');
        this.finished = false;
        this.destroyed = false;
        //   this.reserve = blockLen; // TODO: change when sha2
        this.buf = new Uint8Array(opts.streamBufLen);
        this.pos = 0;
        if (opts.blocks !== undefined) {
          if (opts.blocks * blockLen > this.buf.length) throw new Error('too much blocks');
          copyFast(this.buf, 0, BUFFER, 0, opts.blocks * blockLen);
          this.pos = opts.blocks * blockLen;
        }
        this.canXOF = !!canXOF;
        this.blockLen = blockLen;
        this.outputLen = opts.outputLen;
        this.state = copyBytes(STATE);
        reset(0, 1, (opts.blocks || 0) * blockLen, outBlockLen, maxOutBlocks); // cleanup
        pbkdf2StateMap.set(this, () => this.extractState());
      }
      private restoreState() {
        copyFast(STATE, 0, this.state, 0, STATE.length);
      }
      private saveState() {
        this.state = copyBytes(STATE);
      }
      update(msg: Uint8Array): this {
        abytes(msg);
        if (this.destroyed) throw new Error('Hash instance has been destroyed');
        if (this.finished) throw new Error('Hash#digest() has already been called');
        let msgPos = 0;
        let blocks = Math.ceil((this.pos + msg.length) / blockLen) - 1; // never process last block here!
        if (blocks > 0) {
          this.restoreState();
          let takeBlocks = Math.min(chunks, blocks);
          // first can be unaligned!
          const msgFirstLen = takeBlocks * blockLen - this.pos;
          copyFast(BUFFER, 0, this.buf, 0, this.pos);
          copyFast(BUFFER, this.pos, msg, msgPos, msgFirstLen);
          this.pos = 0;
          msgPos += msgFirstLen;
          processBlocks(0, 1, takeBlocks, maxBlocks, blockLen, 0, 0, 0, 0);
          blocks -= takeBlocks;
          for (; msgPos < msg.length && blocks;) {
            const takeBlocks = Math.min(chunks, blocks);
            copyFast(BUFFER, 0, msg, msgPos, takeBlocks * blockLen);
            processBlocks(0, 1, takeBlocks, maxBlocks, blockLen, 0, 0, 0, 0);
            blocks -= takeBlocks;
            msgPos += takeBlocks * blockLen;
          }
          this.saveState();
          reset(0, 1, 0, outBlockLen, maxOutBlocks);
        }
        // save leftovers
        const leftover = msg.length - msgPos;
        if (leftover) {
          copyFast(this.buf, this.pos, msg, msgPos, leftover);
          this.pos += leftover;
        }
        return this;
      }
      private finish() {
        if (this.finished) throw new Error('Hash#digest() has already been called');
        this.restoreState();
        this.finished = true;
        const isLast = true;
        let take = this.pos;
        let blocks = Math.ceil(take / blockLen);
        copyFast(BUFFER, 0, this.buf, 0, this.pos);
        const left = blocks * blockLen - take; // how much space we have. blockLen-rem except when rem=0
        let padBlocks = 0;
        if (isLast) {
          padBlocks = padding(0, take, maxBlocks, left, blockLen, suffix); // suffix for sha3, nothing for others
          blocks += padBlocks;
        }
        processBlocks(0, 1, blocks, maxBlocks, blockLen, 1, left, padBlocks, 0);
        this.pos = outBlockLen;
        return blocks * blockLen;
      }
      digest(opts: OutputOpts = {}): Uint8Array {
        if (this.destroyed) throw new Error('Hash instance has been destroyed');
        const outChecked = checkOutputOpts(opts, undefined, this.outputLen);
        if (def.lengthInInit && outChecked.dkLen !== this.outputLen)
          throw new RangeError('Set dkLen in create() for this hash');
        this.finish();
        const { out: res, maxWritten } = processOutput(opts, outChecked);
        this.destroy();
        reset(0, 1, maxWritten, outBlockLen, maxOutBlocks);
        return res;
      }
      /**
       * Resets internal state. Makes Hash instance unusable.
       * Reset is impossible for keyed hashes if key is consumed into state. If digest is not consumed
       * by user, they will need to manually call `destroy()` when zeroing is necessary.
       */
      destroy(): void {
        this.destroyed = true;
        this.state.fill(0);
        this.buf.fill(0);
      }
      xof(bytes: number, opts: OutputOpts = {}): Uint8Array {
        if (!canXOF) throw new Error('XOF is not possible for this instance');
        if (this.destroyed) throw new Error('Hash instance has been destroyed');
        const outChecked = checkOutputOpts(opts, bytes);
        if (!this.finished) {
          this.finish();
          this.saveState();
        }
        // XOF mutates module state via processOutBlocks(). Snapshot/restore around calls so
        // stream instances don't leak squeeze state into global hash wrappers.
        this.restoreState();
        const { out, outPos } = outChecked;
        let maxWritten = 0;
        for (let pos = 0; pos < bytes;) {
          if (this.pos >= outBlockLen) {
            // get next squeeze block
            processOutBlocks(0, 1, 1, maxOutBlocks, outBlockLen, 0); // never 'last' in XOF
            maxWritten = outBlockLen;
            copyFast(this.buf, 0, BUFFER, 0, outBlockLen);
            this.pos = 0;
          }
          const take = outBlockLen - this.pos < bytes - pos ? outBlockLen - this.pos : bytes - pos;
          copyFast(out, outPos + pos, this.buf, this.pos, take);
          this.pos += take;
          pos += take;
        }
        this.saveState();
        reset(0, 1, maxWritten, outBlockLen, maxOutBlocks);
        return out;
      }
      // old api
      digestInto(buf: Uint8Array): void {
        // digestInto is the fixed-size surface even for XOF hashes, but callers may provide a
        // larger workspace buffer and expect the tail to stay untouched.
        abytes(buf, undefined, 'output');
        if (buf.length < this.outputLen)
          // Keep short digest destinations aligned with the shared noble-hashes contract:
          // wrong output type -> TypeError, too-short output -> RangeError.
          throw new RangeError(
            'digestInto() expects output buffer of length at least ' + this.outputLen
          );
        this.digest({ out: buf.subarray(0, this.outputLen), dkLen: this.outputLen });
      }
      xofInto(buf: Uint8Array): Uint8Array {
        return this.xof(buf.length, { out: buf });
      }
      /**
       * Clones hash instance. Unsafe: doesn't check whether `to` is valid. Can be used as `clone()`
       * when no options are passed.
       * Reasons to use `_cloneInto` instead of clone: 1) performance 2) reuse instance => all internal
       * buffers are overwritten => causes buffer overwrite which is used for digest in some cases.
       * There are no guarantees for clean-up because it's impossible in JS.
       */
      _cloneInto(to?: this): this {
        if (this.destroyed) throw new Error('Hash instance has been destroyed');
        // Allocate target if needed (ensure same stream buffer capacity).
        const dst =
          to || (new (this as any).constructor({ streamBufLen: this.buf.length }) as this);
        if (!(dst instanceof StreamHash)) throw new Error('wrong instance');
        if (dst.buf.length !== this.buf.length) throw new Error('wrong buffer length');
        // Clones must preserve the public stream metadata too. digest()/digestInto() allocate and
        // validate against outputLen, xof()/xofInto() gate on canXOF, and callers may read blockLen.
        dst.blockLen = this.blockLen;
        dst.outputLen = this.outputLen;
        dst.canXOF = this.canXOF;
        // While absorbing, pos is the end of the pending input. While squeezing,
        // it is the read offset and the rest of the cached output must survive cloning.
        const buffered = this.finished ? outBlockLen : this.pos;
        if (buffered) copyFast(dst.buf, 0, this.buf, 0, buffered);
        dst.pos = this.pos | 0;
        // Snapshot of full engine state used by restoreState().
        dst.state = copyBytes(this.state);
        // Flags
        dst.finished = !!this.finished;
        dst.destroyed = !!this.destroyed;
        return dst;
      }
      // Safe version that clones internal state
      clone(): this {
        return this._cloneInto();
      }
      private extractState(): Uint8Array {
        if (this.destroyed) throw new Error('Hash instance has been destroyed');
        if (this.finished) throw new Error('Hash#digest() has already been called');
        if (this.pos === blockLen) {
          this.restoreState();
          copyFast(BUFFER, 0, this.buf, 0, blockLen);
          processBlocks(0, 1, 1, maxBlocks, blockLen, 0, 0, 0, 0);
          this.saveState();
          this.pos = 0;
          this.buf.fill(0);
          reset(0, 1, 0, outBlockLen, maxOutBlocks);
        }
        return copyBytes(this.state);
      }
    }
    const hashSync = (msg: Uint8Array, opts?: MergeOpts<Opts, OutputOpts>) => {
      abytes(msg);
      if (opts === undefined && outputBlocks <= Math.min(chunks, maxOutBlocks)) {
        const out = new Uint8Array(outputLen);
        let written = BUFFER.length;
        try {
          const blocks =
            init?.(0, maxBlocks, mod, hash, EMPTY_HASH_OPTS as MergeOpts<Opts, OutputOpts>, true)
              ?.blocks ?? 0;
          const length = blocks * blockLen + msg.length;
          if (mod.digest && length <= chunks * blockLen) {
            BUFFER.set(msg, blocks * blockLen);
            mod.digest(
              length,
              maxBlocks,
              blockLen,
              suffix,
              outputBlocks,
              maxOutBlocks,
              outBlockLen
            );
          } else {
            processMessage(msg, blocks);
            if (outputBlocks) processOutBlocks(0, 1, outputBlocks, maxOutBlocks, outBlockLen, 1);
          }
          out.set(digest);
          written = outputBlocks * outBlockLen;
          return out;
        } finally {
          reset(0, 1, written, outBlockLen, maxOutBlocks);
        }
      }
      if (opts === undefined) opts = {} as MergeOpts<Opts, OutputOpts>;
      const outChecked = checkOutputOpts(opts);
      let written = BUFFER.length;
      try {
        const { blocks } = initHash(opts, true);
        processMessage(msg, blocks);
        const { out: res, maxWritten } = processOutput(opts, outChecked);
        written = maxWritten;
        return res;
      } finally {
        reset(0, 1, written, outBlockLen, maxOutBlocks);
      }
    };
    const chunksSync = (parts: Uint8Array[], opts = {} as Opts & OutputOpts) => {
      if (!Array.isArray(parts)) throw new Error('expected array of messages');
      for (const p of parts) abytes(p);
      const outChecked = checkOutputOpts(opts);
      let written = BUFFER.length;
      try {
        const { blocks } = initHash(opts, true);
        processMessages(parts, blocks);
        const { out: res, maxWritten } = processOutput(opts, outChecked);
        written = maxWritten;
        return res;
      } finally {
        reset(0, 1, written, outBlockLen, maxOutBlocks);
      }
    };
    const parallelSync = (chunks: Uint8Array[], opts = {} as Opts & HashParallelOpts) => {
      if (!Array.isArray(chunks)) throw new Error('expected array of messages');
      // Validate user input first. Wrong input must throw before touching module state/memory.
      for (let i = 0; i < chunks.length; i += parallelChunks) {
        const groupLen = Math.min(parallelChunks, chunks.length - i);
        for (let j = 0; j < groupLen; j++)
          if (!isBytes(chunks[i + j]))
            throw new Error(`expected Uint8Array, got type=${typeof chunks[i + j]}`);
        for (let j = 1; j < groupLen; j++) {
          if (chunks[i + j].length !== chunks[i].length)
            throw new Error('different sizes inside chunk');
        }
      }
      const checked = checkParallelOutput(opts, chunks, outputLen, canXOF);
      if (!checked.defer) return parallelGroups(chunks, opts, checked);
      const tmp = checked.out.map(() => new Uint8Array(checked.dkLen));
      try {
        parallelGroups(chunks, opts, { dkLen: checked.dkLen, out: tmp });
        for (let i = 0; i < tmp.length; i++) checked.out[i].set(tmp[i]);
        return checked.out;
      } finally {
        for (const digest of tmp) digest.fill(0);
      }
    };
    const parallelGroups = (
      chunks: Uint8Array[],
      opts: Opts & HashParallelOpts,
      outChecked: ParallelOutput
    ) => {
      for (let i = 0; i < chunks.length; i += parallelChunks) {
        const groupLen = Math.min(parallelChunks, chunks.length - i);
        const msgLen = chunks[i].length;
        // Tree-parallel hashes (BLAKE3) parallelize a single large message across all cores x SIMD.
        // For small batches of large messages, hashing each message with the full workspace avoids
        // starving cores/SIMD and prevents tiny buffer slicing.
        if (
          def.treeParallel &&
          platform === 'wasm_threads' &&
          groupLen > 1 &&
          ((groupLen <= 8 && msgLen >= 65536) ||
            (groupLen <= 16 && msgLen >= 262144) ||
            (groupLen <= 24 && msgLen >= 2 * 1024 * 1024))
        ) {
          for (let j = 0; j < groupLen; j++) {
            const laneOut = { dkLen: outChecked.dkLen, out: outChecked.out[i + j], outPos: 0 };
            let written = BUFFER.length;
            try {
              reset(0, 1, 0, outBlockLen, maxOutBlocks);
              const initRes = init ? initialize(maxBlocks, opts as any, true) : undefined;
              const blocks = initRes && initRes.blocks !== undefined ? initRes.blocks : 0;
              processMessage(chunks[i + j], blocks);
              const { maxWritten } = processOutput(opts as any, laneOut);
              written = maxWritten;
            } finally {
              reset(0, 1, written, outBlockLen, maxOutBlocks);
            }
          }
          continue;
        }
        const groupMaxBlocks = Math.floor(BUFFER.length / (blockLen * groupLen));
        const groupMaxOutBlocks = Math.floor(BUFFER.length / (outBlockLen * groupLen));
        let written = groupMaxBlocks * blockLen;
        try {
          let blocks = 0;
          if (init) {
            reset(0, groupLen, 0, outBlockLen, groupMaxOutBlocks);
            const i = initialize(groupMaxBlocks, opts as any, true);
            if (i && i.blocks !== undefined) blocks = i.blocks;
            // Initialization may hash internally; clone its result before processing any lane.
            for (let j = 1; j < groupLen; j++) {
              copyFast(STATE_CHUNKS[j], 0, STATE_CHUNKS[0], 0, STATE_CHUNKS[0].length);
              copyFast(BUFFER, j * groupMaxBlocks * blockLen, BUFFER, 0, blocks * blockLen);
            }
          }
          processMessageParallel(chunks, i, groupLen, blocks, groupMaxBlocks);
          const { maxWritten } = processOutputParallel(groupLen, groupMaxOutBlocks, outChecked, i);
          written = maxWritten;
        } finally {
          reset(0, groupLen, written, outBlockLen, groupMaxOutBlocks);
        }
      }
      return outChecked.out;
    };
    const setupTick = (
      setup: AsyncSetup & { isAsync?: boolean },
      total: number,
      opts?: AsyncRunOpts
    ) => {
      const rawSetup = setup as AsyncSetup & { isAsync?: boolean };
      const rawOpts = opts as AsyncRunOpts | undefined;
      return !rawSetup.isAsync
        ? !rawOpts?.onProgress
          ? (rawSetup({ total: 0 }), (_inc?: number) => false)
          : rawSetup({ total, onProgress: rawOpts.onProgress })
        : rawSetup({
            total,
            asyncTick: rawOpts?.asyncTick,
            onProgress: rawOpts?.onProgress,
            nextTick: rawOpts?.nextTick,
          });
    };
    const hashRun = mkAsync(function* (
      setup: AsyncSetup,
      msg: Uint8Array,
      opts = {} as MergeOpts<Opts, OutputOpts> & AsyncRunOpts
    ) {
      const setupMode = setup as AsyncSetup & { isAsync?: boolean };
      if (!setupMode.isAsync && !opts?.onProgress) return hashSync(msg, opts);
      const tick = setupTick(setupMode, msg.length, opts);
      const out = hashSync(msg, opts);
      if ((setupMode.isAsync || !!opts?.onProgress) && tick(msg.length)) yield;
      return out;
    });
    const chunksRun = mkAsync(function* (
      setup: AsyncSetup,
      parts: Uint8Array[],
      opts = {} as Opts & OutputOpts & AsyncRunOpts
    ) {
      const setupMode = setup as AsyncSetup & { isAsync?: boolean };
      if (!setupMode.isAsync && !opts?.onProgress) return chunksSync(parts, opts);
      let total = 0;
      for (const p of parts) total += p.length;
      const tick = setupTick(setupMode, total, opts);
      const out = chunksSync(parts, opts);
      if ((setupMode.isAsync || !!opts?.onProgress) && tick(total)) yield;
      return out;
    });
    const parallelRun = mkAsync(function* (
      setup: AsyncSetup,
      parts: Uint8Array[],
      opts = {} as Opts & HashParallelOpts & AsyncRunOpts
    ) {
      const setupMode = setup as AsyncSetup & { isAsync?: boolean };
      if (!setupMode.isAsync && !opts?.onProgress) return parallelSync(parts, opts);
      let total = 0;
      for (const p of parts) total += p.length;
      const tick = setupTick(setupMode, total, opts);
      const out = parallelSync(parts, opts);
      if ((setupMode.isAsync || !!opts?.onProgress) && tick(total)) yield;
      return out;
    });
    hashImpl = digestShort
      ? (msg, opts) => {
          if (opts === undefined && msg instanceof Uint8Array) {
            const len = msg.length;
            if (len <= shortMaxLen) {
              if (len) BUFFER.set(msg, 0);
              digestShort(len, blockLen, suffix, outWords64);
              const out = new Uint8Array(outputLen);
              for (let i = 0; i < outputLen; i++) out[i] = BUFFER[i];
              for (let i = 0; i < wipeWords32; i++) BUF32[i] = 0;
              return out as Uint8Array;
            }
          }
          return hashSync(msg, opts as MergeOpts<Opts, OutputOpts>);
        }
      : (msg, opts) => hashSync(msg, opts as MergeOpts<Opts, OutputOpts>);
    hashAsyncImpl = async (msg, opts?: MergeOpts<Opts, OutputOpts> & AsyncRunOpts) => {
      const rawOpts = (opts || {}) as MergeOpts<Opts, OutputOpts> & AsyncRunOpts;
      return hashRun.async(msg, rawOpts);
    };
    chunksImpl = (parts: Uint8Array[], opts = {} as Opts & OutputOpts) =>
      chunksSync(parts, opts as Opts & OutputOpts);
    chunksAsyncImpl = async (parts: Uint8Array[], opts?: Opts & OutputOpts & AsyncRunOpts) => {
      const rawOpts = (opts || {}) as Opts & OutputOpts & AsyncRunOpts;
      return chunksRun.async(parts, rawOpts);
    };
    parallelImpl = (parts: Uint8Array[], opts = {} as Opts & HashParallelOpts) =>
      parallelSync(parts, opts as Opts & HashParallelOpts);
    parallelAsyncImpl = async (
      parts: Uint8Array[],
      opts?: Opts & HashParallelOpts & AsyncRunOpts
    ) => {
      const rawOpts = (opts || {}) as Opts & HashParallelOpts & AsyncRunOpts;
      return parallelRun.async(parts, rawOpts);
    };
    createImpl = (opts = {} as CreateOpts<Opts>) => {
      const rawOpts = opts as CreateOpts<Opts>;
      reset(0, 1, 0, outBlockLen, maxOutBlocks);
      const { blocks, outputLen } = initHash(rawOpts);
      return new StreamHash({
        ...rawOpts,
        streamBufLen: blockLen,
        blocks,
        outputLen,
      }) as HashStream<Opts>;
    };
  }
  // Trampoline: init only on first usage
  hashImpl = (msg, opts) => {
    lazyInit();
    return hashImpl(msg, opts);
  };
  hashAsyncImpl = (msg, opts) => {
    lazyInit();
    return hashAsyncImpl(msg, opts);
  };
  chunksImpl = (parts, opts) => {
    lazyInit();
    return chunksImpl(parts, opts);
  };
  chunksAsyncImpl = (parts, opts) => {
    lazyInit();
    return chunksAsyncImpl(parts, opts);
  };
  parallelImpl = (chunks, opts) => {
    lazyInit();
    return parallelImpl(chunks, opts);
  };
  parallelAsyncImpl = (chunks, opts) => {
    lazyInit();
    return parallelAsyncImpl(chunks, opts);
  };
  createImpl = (opts) => {
    lazyInit();
    return createImpl(opts);
  };
  const hash = ((msg, opts: MergeOpts<Opts, OutputOpts> | undefined = undefined) =>
    hashImpl(msg, opts as MergeOpts<Opts, OutputOpts>)) as HashInstance<Opts>;
  const chunksFn = (parts: Uint8Array[], opts = {} as Opts & OutputOpts) => chunksImpl(parts, opts);
  Object.assign(chunksFn, {
    async: (parts: Uint8Array[], opts?: Opts & OutputOpts & AsyncRunOpts) =>
      chunksAsyncImpl(parts, opts),
  });
  const parallel = (chunks: Uint8Array[], opts = {} as Opts & HashParallelOpts) =>
    parallelImpl(chunks, opts);
  Object.assign(parallel, {
    async: (chunks: Uint8Array[], opts?: Opts & HashParallelOpts & AsyncRunOpts) =>
      parallelAsyncImpl(chunks, opts),
  });
  Object.assign(hash, {
    async: (msg: Uint8Array, opts?: Opts & OutputOpts & AsyncRunOpts) =>
      hashAsyncImpl(msg, opts as (MergeOpts<Opts, OutputOpts> & AsyncRunOpts) | undefined),
    chunks: chunksFn,
    parallel,
    stream: (input: HashStreamInput, opts?: MergeOpts<Opts, HashStreamOpts>) =>
      streamHash((o) => createImpl(o), outputLen, canXOF, input, opts),
    create: (opts = {} as CreateOpts<Opts>) => createImpl(opts),
    getPlatform: () => platform,
    canXOF: !!canXOF,
    outputLen,
    blockLen,
    oid,
  });
  pbkdf2FastMap.set(hash, () => {
    if (!inited) lazyInit();
    return pbkdf2ChunkImpl;
  });
  return Object.freeze(hash) as HashInstance<Opts>;
}
