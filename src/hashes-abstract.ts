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

export type KTMod = {
  readonly segments: {
    readonly buffer: Uint8Array;
    readonly cvBuffer: Uint8Array;
    readonly state: Uint8Array;
    readonly state_chunks: ReadonlyArray<Uint8Array>;
    readonly leaf: Uint8Array;
  };
  initKeccak(): void;
  _keccakF1(pos: number): void;
  processLeaves(batchPos: number, batchLen: number, perBatch: number, leafBufOff: number): void;
  processLeaves_start?(
    batchPos: number,
    batchLen: number,
    perBatch: number,
    leafBufOff: number
  ): number;
  _worker_join?(mask: number): void;
  absorbPartial(pos: number, bufOffBytes: number, len: number): void;
  absorbLeaf(bufOffBytes: number, len: number): void;
  absorbCVs(pos: number, cvOff: number, cvCount: number): void;
  finalizeSponge(pos: number, suffix: number): void;
  flushLeaf(finalPos: number): void;
  squeezeBlocks(pos: number, bufOffU64: number, blocks: number, isLast: number): void;
  processParallelSmall(
    batchPos: number,
    batchLen: number,
    perBatch: number,
    strideBlocks: number
  ): void;
  digestShort?(len: number): void;
  reset(batchPos: number, batchLen: number, maxWrittenBytes: number, clearCvs: number): void;
};

/** Hash algorithm definition shared by all runtime/target wrappers. */
export type HashDef<Mod extends HashMod | KTMod, Opts = undefined> = {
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
  /** Minimum allowed `opts.dkLen` (e.g., 1 for RFC 9861 TurboSHAKE and KangarooTwelve). */
  minDkLen?: number;
  /** Optional 1-block zero-state-touching fast-path max message length in bytes. */
  shortMaxLen?: number;
  /** Whether the hash supports variable-length XOF output. */
  canXOF?: boolean;
  /** Digest length is part of the initial state and cannot change at finalization. */
  lengthInInit?: boolean;
  /** Whether single-message hashing already parallelizes internally across threads (e.g. BLAKE3 tree). */
  treeParallel?: boolean;
  /** KangarooTwelve tree-hashing module marker (RFC 9861 §3). */
  kt?: true;
  /** Optional ASN.1 object identifier for fixed-output hash variants. */
  oid?: Uint8Array;
  /**
   * Initialize state and optionally override block count or effective output length.
   * @param batchPos - batch slot being initialized.
   * @param maxBlocks - maximum number of blocks available in the shared buffers.
   * @param mod - backend hash module implementation for this batch slot.
   * @param hash - public hash helper being configured.
   * @param opts - merged hash and output options for this initialization; see {@link MergeOpts}.
   * @returns Optional overrides for preloaded block count, effective output length, or domain suffix.
   */
  init?: (
    batchPos: number,
    maxBlocks: number,
    mod: Mod,
    hash: HashInstance<Opts>,
    opts: MergeOpts<Opts, OutputOpts>,
    last?: boolean
    // We can use HashOpts via `this`.
  ) => void | { blocks?: number; outputLen?: number; suffix?: number };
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
  canXOF?: boolean,
  minDkLen = 0
): ParallelOutput & { defer: boolean } => {
  const count = messages.length;
  const raw = (isBytes(opts) ? {} : opts || {}) as HashParallelOpts;
  const length = Object.hasOwn(raw, 'dkLen') ? raw.dkLen : undefined;
  const rawOut = Object.hasOwn(raw, 'out') ? raw.out : undefined;
  const rawOutPos = Object.hasOwn(raw, 'outPos') ? raw.outPos : undefined;
  if (length !== undefined) anumber(length, 'opts.dkLen');
  if (rawOutPos !== undefined) anumber(rawOutPos, 'opts.outPos');
  const dkLen = length === undefined ? outputLen : length;
  if (dkLen < minDkLen) throw new RangeError(`"opts.dkLen" must be >= ${minDkLen}, got ${dkLen}`);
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

const checkStreamOutput = (
  opts: OutputOpts,
  outputLen: number,
  canXOF?: boolean,
  minDkLen = 0
): OutputOpts => {
  const outOpts: OutputOpts = {};
  const dkLen = Object.hasOwn(opts, 'dkLen') ? opts.dkLen : undefined;
  const out = Object.hasOwn(opts, 'out') ? opts.out : undefined;
  const outPos = Object.hasOwn(opts, 'outPos') ? opts.outPos : undefined;
  if (dkLen !== undefined) {
    anumber(dkLen, 'opts.dkLen');
    if (dkLen < minDkLen) throw new RangeError(`"opts.dkLen" must be >= ${minDkLen}, got ${dkLen}`);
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
  opts?: MergeOpts<Opts, HashStreamOpts>,
  minDkLen = 0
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
  const digestOpts = checkStreamOutput(raw, outputLen, canXOF, minDkLen);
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

const K12_CHUNK_LEN = 8192;
const K12_EMPTY = /* @__PURE__ */ Uint8Array.of();
const K12_ZERO = /* @__PURE__ */ Uint8Array.of(0);
const K12_TREE = /* @__PURE__ */ Uint8Array.from([3, 0, 0, 0, 0, 0, 0, 0]);
const K12_FINAL = /* @__PURE__ */ Uint8Array.from([0xff, 0xff]);

function rightEncodeK12(n: number): Uint8Array {
  if (n === 0) return K12_ZERO;
  const res: number[] = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) res.unshift(x % 256);
  res.push(res.length);
  return Uint8Array.from(res);
}

// KangarooTwelve (RFC 9861 §3) wrapper with 8 KiB SIMD/threaded leaf processing and double buffering.
function mkKTHash<Opts extends { personalization?: Uint8Array }>(
  modFn: () => KTMod,
  def: HashDef<KTMod, Opts>,
  platform?: string
): HashInstance<Opts> {
  const { outputLen, blockLen: rate, canXOF = true, oid } = def;
  const minDkLen = def.minDkLen ?? 1;
  const shortMaxLen = def.shortMaxLen ?? rate - 2;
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
  let inited = false;

  function lazyInit() {
    if (inited) throw new Error('second lazyInit call');
    const mod = modFn();
    inited = true;
    mod.initKeccak();
    const {
      processLeaves,
      processLeaves_start,
      _worker_join,
      absorbPartial,
      absorbLeaf,
      absorbCVs,
      finalizeSponge,
      flushLeaf,
      squeezeBlocks,
      processParallelSmall,
      reset,
    } = mod;
    const BUFFER: Uint8Array = mod.segments.buffer;
    const BUF32 = new Int32Array(BUFFER.buffer, BUFFER.byteOffset, BUFFER.byteLength >>> 2);
    const STATE_CHUNKS: ReadonlyArray<Uint8Array> = mod.segments.state_chunks;
    const STATE0: Uint8Array = STATE_CHUNKS[0];
    const LEAF: Uint8Array = mod.segments.leaf;
    const isWasm = platform === 'wasm' || platform === 'wasm_threads';
    const digestShort =
      isWasm && typeof mod.digestShort === 'function' ? mod.digestShort : undefined;
    const wipeWords32 = Math.ceil(outputLen / 8) * 2;
    const maxLeaves = Math.floor(BUFFER.length / K12_CHUNK_LEN);
    const halfLeaves = maxLeaves >> 1;
    const maxOutBlocks = Math.floor(BUFFER.length / rate);

    function checkPers(opts?: Opts & OutputOpts): Uint8Array {
      if (!opts || isBytes(opts)) return K12_EMPTY;
      const p = Object.hasOwn(opts, 'personalization') ? opts.personalization : undefined;
      if (p === undefined) return K12_EMPTY;
      abytes(p, undefined, 'personalization');
      return p;
    }

    function checkOutputOpts(
      o = {} as OutputOpts,
      bytes?: number,
      defaultLen: number = outputLen
    ): { dkLen: number; out: Uint8Array; outPos: number } {
      const raw = (isBytes(o) ? {} : o || {}) as OutputOpts;
      const length = Object.hasOwn(raw, 'dkLen') ? raw.dkLen : undefined;
      const rawOut = Object.hasOwn(raw, 'out') ? raw.out : undefined;
      const rawOutPos = Object.hasOwn(raw, 'outPos') ? raw.outPos : undefined;
      if (length !== undefined) anumber(length, 'opts.dkLen');
      if (rawOutPos !== undefined) anumber(rawOutPos, 'opts.outPos');
      if (rawOut !== undefined) abytes(rawOut, undefined, 'output');
      if (bytes !== undefined) anumber(bytes, 'xof.bytes');
      const dkLen = bytes !== undefined ? bytes : length === undefined ? defaultLen : length;
      if (bytes === undefined && dkLen < minDkLen)
        throw new RangeError(`"opts.dkLen" must be >= ${minDkLen}, got ${dkLen}`);
      const out = rawOut || new Uint8Array(dkLen);
      const outPos = rawOutPos === undefined ? 0 : rawOutPos;
      if (outPos < 0 || outPos + dkLen > out.length) throw new RangeError('out/outPos too small');
      return { dkLen, out, outPos };
    }

    function squeezeSlot(
      slot: number,
      out: Uint8Array,
      outPos: number,
      dkLen: number,
      bufByteOff = 0,
      capBlocks = maxOutBlocks
    ): number {
      const bufOffU64 = bufByteOff >>> 3;
      const blocksTotal = Math.ceil(dkLen / rate);
      let produced = 0;
      let blocksLeft = blocksTotal;
      let maxWritten = 0;
      while (blocksLeft > 0) {
        const takeBlocks = blocksLeft > capBlocks ? capBlocks : blocksLeft;
        const isLast = blocksLeft === takeBlocks ? 1 : 0;
        squeezeBlocks(slot, bufOffU64, takeBlocks, isLast);
        const emitted = takeBlocks * rate;
        const need = dkLen - produced;
        const takeBytes = need < emitted ? need : emitted;
        copyFast(out, outPos + produced, BUFFER, bufByteOff, takeBytes);
        if (emitted > maxWritten) maxWritten = emitted;
        produced += takeBytes;
        blocksLeft -= takeBlocks;
      }
      return maxWritten;
    }

    // Runs contiguous full 8 KiB leaves from `src[pos .. pos + count * 8192)`,
    // overlapping JS copies with worker threads via double-buffering when available.
    function runContiguousLeaves(src: Uint8Array, pos: number, count: number): void {
      if (count <= 0) return;
      if (processLeaves_start && _worker_join && halfLeaves >= 2 && count > halfLeaves) {
        let rem = count;
        let curHalf = 0;
        let inFlight = 0;
        let hasPending = false;
        let pendingOff = 0;
        let pendingCnt = 0;
        try {
          while (rem > 0) {
            const take = rem > halfLeaves ? halfLeaves : rem;
            const leafOff = curHalf * halfLeaves;
            copyFast(BUFFER, leafOff * K12_CHUNK_LEN, src, pos, take * K12_CHUNK_LEN);
            if (hasPending) {
              if (inFlight) {
                _worker_join(inFlight);
                inFlight = 0;
              }
              absorbCVs(0, pendingOff, pendingCnt);
              hasPending = false;
            }
            if (rem > take) {
              inFlight = processLeaves_start(0, take, 1, leafOff);
              pendingOff = leafOff;
              pendingCnt = take;
              hasPending = true;
            } else {
              processLeaves(0, take, 1, leafOff);
              absorbCVs(0, leafOff, take);
            }
            pos += take * K12_CHUNK_LEN;
            rem -= take;
            curHalf ^= 1;
          }
        } finally {
          if (inFlight) _worker_join(inFlight);
        }
        return;
      }
      let rem = count;
      while (rem > 0) {
        const take = rem > maxLeaves ? maxLeaves : rem;
        copyFast(BUFFER, 0, src, pos, take * K12_CHUNK_LEN);
        processLeaves(0, take, 1, 0);
        absorbCVs(0, 0, take);
        pos += take * K12_CHUNK_LEN;
        rem -= take;
      }
    }

    // Drain a list of byte slices as 8 KiB leaves (with optional final partial leaf) into slot 0.
    // Returns the number of leaves processed.
    function drainPartsAsLeaves(parts: Uint8Array[]): number {
      let total = 0;
      for (let i = 0; i < parts.length; i++) total += parts[i].length;
      if (total === 0) return 0;
      let leavesDone = 0;
      let pIdx = 0;
      let pOff = 0;
      let rem = total;
      const capBytes = maxLeaves * K12_CHUNK_LEN;
      while (rem >= K12_CHUNK_LEN) {
        const fullLeaves = Math.min(maxLeaves, Math.floor(rem / K12_CHUNK_LEN));
        const takeBytes = Math.min(fullLeaves * K12_CHUNK_LEN, capBytes);
        let written = 0;
        while (written < takeBytes) {
          const cur = parts[pIdx];
          const avail = cur.length - pOff;
          const n = takeBytes - written < avail ? takeBytes - written : avail;
          copyFast(BUFFER, written, cur, pOff, n);
          written += n;
          pOff += n;
          if (pOff === cur.length) {
            pIdx++;
            pOff = 0;
          }
        }
        processLeaves(0, fullLeaves, 1, 0);
        absorbCVs(0, 0, fullLeaves);
        leavesDone += fullLeaves;
        rem -= takeBytes;
      }
      if (rem > 0) {
        let written = 0;
        while (written < rem) {
          const cur = parts[pIdx];
          const avail = cur.length - pOff;
          const n = rem - written < avail ? rem - written : avail;
          copyFast(BUFFER, written, cur, pOff, n);
          written += n;
          pOff += n;
          if (pOff === cur.length) {
            pIdx++;
            pOff = 0;
          }
        }
        absorbLeaf(0, rem);
        flushLeaf(0);
        leavesDone++;
      }
      return leavesDone;
    }

    function hashOne(
      msg: Uint8Array,
      pers: Uint8Array,
      out: Uint8Array,
      outPos: number,
      dkLen: number
    ): void {
      const persEnc = rightEncodeK12(pers.length);
      const totalLen = msg.length + pers.length + persEnc.length;
      let written = BUFFER.length;
      let clearCvs = maxLeaves;
      try {
        if (totalLen <= K12_CHUNK_LEN) {
          if (msg.length) copyFast(BUFFER, 0, msg, 0, msg.length);
          if (pers.length) copyFast(BUFFER, msg.length, pers, 0, pers.length);
          BUFFER.set(persEnc, msg.length + pers.length);
          absorbPartial(0, 0, totalLen);
          finalizeSponge(0, 0x07);
          written = squeezeSlot(0, out, outPos, dkLen);
          clearCvs = 0;
          return;
        }
        // Tree mode: absorb S_0 (first 8192 bytes) || K12_TREE
        let totalLeaves = 0;
        if (msg.length >= K12_CHUNK_LEN) {
          copyFast(BUFFER, 0, msg, 0, K12_CHUNK_LEN);
          BUFFER.set(K12_TREE, K12_CHUNK_LEN);
          absorbPartial(0, 0, K12_CHUNK_LEN + 8);
          const msgAfter = msg.length - K12_CHUNK_LEN;
          const fullMsgLeaves = Math.floor(msgAfter / K12_CHUNK_LEN);
          if (fullMsgLeaves > 0) {
            runContiguousLeaves(msg, K12_CHUNK_LEN, fullMsgLeaves);
            totalLeaves += fullMsgLeaves;
          }
          const msgTailStart = K12_CHUNK_LEN + fullMsgLeaves * K12_CHUNK_LEN;
          const tailParts: Uint8Array[] = [];
          if (msgTailStart < msg.length) tailParts.push(msg.subarray(msgTailStart));
          if (pers.length) tailParts.push(pers);
          tailParts.push(persEnc);
          totalLeaves += drainPartsAsLeaves(tailParts);
        } else {
          // S_0 spans msg + beginning of pers/persEnc.
          const all = pers.length ? [msg, pers, persEnc] : [msg, persEnc];
          let pIdx = 0;
          let pOff = 0;
          let s0Written = 0;
          while (s0Written < K12_CHUNK_LEN) {
            const cur = all[pIdx];
            const avail = cur.length - pOff;
            const n = K12_CHUNK_LEN - s0Written < avail ? K12_CHUNK_LEN - s0Written : avail;
            copyFast(BUFFER, s0Written, cur, pOff, n);
            s0Written += n;
            pOff += n;
            if (pOff === cur.length) {
              pIdx++;
              pOff = 0;
            }
          }
          BUFFER.set(K12_TREE, K12_CHUNK_LEN);
          absorbPartial(0, 0, K12_CHUNK_LEN + 8);
          const tailParts: Uint8Array[] = [];
          if (pIdx < all.length) {
            if (pOff < all[pIdx].length) tailParts.push(all[pIdx].subarray(pOff));
            for (let k = pIdx + 1; k < all.length; k++) tailParts.push(all[k]);
          }
          totalLeaves += drainPartsAsLeaves(tailParts);
        }
        const nEnc = rightEncodeK12(totalLeaves);
        BUFFER.set(nEnc, 0);
        BUFFER.set(K12_FINAL, nEnc.length);
        absorbPartial(0, 0, nEnc.length + 2);
        finalizeSponge(0, 0x06);
        written = squeezeSlot(0, out, outPos, dkLen);
        clearCvs = 0;
      } finally {
        reset(0, 1, written, clearCvs);
      }
    }

    function hashParts(
      parts: Uint8Array[],
      pers: Uint8Array,
      out: Uint8Array,
      outPos: number,
      dkLen: number
    ): void {
      const persEnc = rightEncodeK12(pers.length);
      const all: Uint8Array[] = [];
      let totalLen = 0;
      for (let i = 0; i < parts.length; i++) {
        if (parts[i].length) {
          all.push(parts[i]);
          totalLen += parts[i].length;
        }
      }
      if (pers.length) {
        all.push(pers);
        totalLen += pers.length;
      }
      all.push(persEnc);
      totalLen += persEnc.length;

      let written = BUFFER.length;
      let clearCvs = maxLeaves;
      try {
        if (totalLen <= K12_CHUNK_LEN) {
          let off = 0;
          for (let i = 0; i < all.length; i++) {
            copyFast(BUFFER, off, all[i], 0, all[i].length);
            off += all[i].length;
          }
          absorbPartial(0, 0, totalLen);
          finalizeSponge(0, 0x07);
          written = squeezeSlot(0, out, outPos, dkLen);
          clearCvs = 0;
          return;
        }
        let pIdx = 0;
        let pOff = 0;
        let s0Written = 0;
        while (s0Written < K12_CHUNK_LEN) {
          const cur = all[pIdx];
          const avail = cur.length - pOff;
          const n = K12_CHUNK_LEN - s0Written < avail ? K12_CHUNK_LEN - s0Written : avail;
          copyFast(BUFFER, s0Written, cur, pOff, n);
          s0Written += n;
          pOff += n;
          if (pOff === cur.length) {
            pIdx++;
            pOff = 0;
          }
        }
        BUFFER.set(K12_TREE, K12_CHUNK_LEN);
        absorbPartial(0, 0, K12_CHUNK_LEN + 8);
        const tailParts: Uint8Array[] = [];
        if (pIdx < all.length) {
          if (pOff < all[pIdx].length) tailParts.push(all[pIdx].subarray(pOff));
          for (let k = pIdx + 1; k < all.length; k++) tailParts.push(all[k]);
        }
        const totalLeaves = drainPartsAsLeaves(tailParts);
        const nEnc = rightEncodeK12(totalLeaves);
        BUFFER.set(nEnc, 0);
        BUFFER.set(K12_FINAL, nEnc.length);
        absorbPartial(0, 0, nEnc.length + 2);
        finalizeSponge(0, 0x06);
        written = squeezeSlot(0, out, outPos, dkLen);
        clearCvs = 0;
      } finally {
        reset(0, 1, written, clearCvs);
      }
    }

    class KTStream {
      canXOF: boolean;
      blockLen: number;
      outputLen: number;
      private finalState: Uint8Array;
      private leafState: Uint8Array | undefined;
      private squeezeBuf: Uint8Array;
      private squeezePos: number;
      private chunkPos: number;
      private chunksDone: number;
      private inTree: boolean;
      private leafActive: boolean;
      private personalization: Uint8Array;
      private finished: boolean;
      private destroyed: boolean;

      constructor(outLen: number, pers: Uint8Array) {
        this.canXOF = !!canXOF;
        this.blockLen = rate;
        this.outputLen = outLen;
        this.finalState = new Uint8Array(STATE0.length);
        this.leafState = undefined;
        this.squeezeBuf = new Uint8Array(rate);
        this.squeezePos = rate;
        this.chunkPos = 0;
        this.chunksDone = 0;
        this.inTree = false;
        this.leafActive = false;
        this.personalization = pers.length ? copyBytes(pers) : K12_EMPTY;
        this.finished = false;
        this.destroyed = false;
      }

      private restore() {
        copyFast(STATE0, 0, this.finalState, 0, STATE0.length);
        if (this.leafActive && this.leafState) copyFast(LEAF, 0, this.leafState, 0, LEAF.length);
      }
      private save() {
        copyFast(this.finalState, 0, STATE0, 0, STATE0.length);
        if (this.leafActive) {
          if (!this.leafState) this.leafState = new Uint8Array(LEAF.length);
          copyFast(this.leafState, 0, LEAF, 0, LEAF.length);
        } else if (this.leafState) {
          this.leafState.fill(0);
        }
      }

      private absorbLoaded(data: Uint8Array) {
        let pos = 0;
        const len = data.length;
        while (pos < len) {
          if (this.chunkPos === K12_CHUNK_LEN) {
            if (!this.inTree) {
              BUFFER.set(K12_TREE, 0);
              absorbPartial(0, 0, 8);
              this.inTree = true;
              this.chunkPos = 0;
            } else if (this.leafActive) {
              flushLeaf(0);
              this.leafActive = false;
              this.chunksDone++;
              this.chunkPos = 0;
            }
          }
          if (!this.inTree) {
            const take = Math.min(K12_CHUNK_LEN - this.chunkPos, len - pos);
            copyFast(BUFFER, 0, data, pos, take);
            absorbPartial(0, 0, take);
            this.chunkPos += take;
            pos += take;
          } else if (this.chunkPos === 0 && len - pos >= K12_CHUNK_LEN) {
            const fullLeaves = Math.floor((len - pos) / K12_CHUNK_LEN);
            runContiguousLeaves(data, pos, fullLeaves);
            this.chunksDone += fullLeaves;
            pos += fullLeaves * K12_CHUNK_LEN;
          } else {
            const take = Math.min(K12_CHUNK_LEN - this.chunkPos, len - pos);
            copyFast(BUFFER, 0, data, pos, take);
            absorbLeaf(0, take);
            this.leafActive = true;
            this.chunkPos += take;
            pos += take;
            if (this.chunkPos === K12_CHUNK_LEN) {
              flushLeaf(0);
              this.leafActive = false;
              this.chunksDone++;
              this.chunkPos = 0;
            }
          }
        }
      }

      update(msg: Uint8Array): this {
        abytes(msg);
        if (this.destroyed) throw new Error('Hash instance has been destroyed');
        if (this.finished) throw new Error('Hash#digest() has already been called');
        if (msg.length === 0) return this;
        let written = BUFFER.length;
        let clearCvs = maxLeaves;
        try {
          this.restore();
          this.absorbLoaded(msg);
          this.save();
          written = 0;
          clearCvs = 0;
        } finally {
          reset(0, 1, written, clearCvs);
        }
        return this;
      }

      private finishLoaded() {
        if (this.finished) throw new Error('Hash#digest() has already been called');
        this.finished = true;
        if (this.personalization.length) this.absorbLoaded(this.personalization);
        this.absorbLoaded(rightEncodeK12(this.personalization.length));
        if (this.inTree) {
          if (this.leafActive) {
            flushLeaf(0);
            this.leafActive = false;
            this.chunksDone++;
          }
          const nEnc = rightEncodeK12(this.chunksDone);
          BUFFER.set(nEnc, 0);
          BUFFER.set(K12_FINAL, nEnc.length);
          absorbPartial(0, 0, nEnc.length + 2);
          finalizeSponge(0, 0x06);
        } else {
          finalizeSponge(0, 0x07);
        }
        this.squeezePos = rate;
      }

      digest(opts: OutputOpts = {}): Uint8Array {
        if (this.destroyed) throw new Error('Hash instance has been destroyed');
        if (this.finished) throw new Error('Hash#digest() has already been called');
        const outChecked = checkOutputOpts(opts, undefined, this.outputLen);
        let written = BUFFER.length;
        let clearCvs = maxLeaves;
        try {
          this.restore();
          this.finishLoaded();
          written = squeezeSlot(0, outChecked.out, outChecked.outPos, outChecked.dkLen);
          clearCvs = 0;
          this.destroy();
          return outChecked.out;
        } finally {
          reset(0, 1, written, clearCvs);
        }
      }

      xof(bytes: number, opts: OutputOpts = {}): Uint8Array {
        if (!canXOF) throw new Error('XOF is not possible for this instance');
        if (this.destroyed) throw new Error('Hash instance has been destroyed');
        const outChecked = checkOutputOpts(opts, bytes);
        let written = BUFFER.length;
        let clearCvs = maxLeaves;
        try {
          this.restore();
          if (!this.finished) this.finishLoaded();
          const { out, outPos } = outChecked;
          let maxW = 0;
          for (let pos = 0; pos < bytes;) {
            if (this.squeezePos >= rate) {
              squeezeBlocks(0, 0, 1, 0);
              maxW = rate;
              copyFast(this.squeezeBuf, 0, BUFFER, 0, rate);
              this.squeezePos = 0;
            }
            const take =
              rate - this.squeezePos < bytes - pos ? rate - this.squeezePos : bytes - pos;
            copyFast(out, outPos + pos, this.squeezeBuf, this.squeezePos, take);
            this.squeezePos += take;
            pos += take;
          }
          this.save();
          written = maxW;
          clearCvs = 0;
          return out;
        } finally {
          reset(0, 1, written, clearCvs);
        }
      }

      digestInto(buf: Uint8Array): void {
        abytes(buf, undefined, 'output');
        if (buf.length < this.outputLen)
          throw new RangeError(
            'digestInto() expects output buffer of length at least ' + this.outputLen
          );
        this.digest({ out: buf.subarray(0, this.outputLen), dkLen: this.outputLen });
      }

      xofInto(buf: Uint8Array): Uint8Array {
        return this.xof(buf.length, { out: buf });
      }

      destroy(): void {
        this.destroyed = true;
        this.finalState.fill(0);
        if (this.leafState) this.leafState.fill(0);
        this.squeezeBuf.fill(0);
        if (this.personalization !== K12_EMPTY) {
          this.personalization.fill(0);
          this.personalization = K12_EMPTY;
        }
      }

      _cloneInto(to?: this): this {
        if (this.destroyed) throw new Error('Hash instance has been destroyed');
        const dst = (to || new KTStream(this.outputLen, K12_EMPTY)) as this;
        if (!(dst instanceof KTStream)) throw new Error('wrong instance');
        dst.blockLen = this.blockLen;
        dst.outputLen = this.outputLen;
        dst.canXOF = this.canXOF;
        copyFast(dst.finalState, 0, this.finalState, 0, this.finalState.length);
        if (this.leafActive && this.leafState) {
          if (!dst.leafState) dst.leafState = new Uint8Array(this.leafState.length);
          copyFast(dst.leafState, 0, this.leafState, 0, this.leafState.length);
        } else if (dst.leafState) {
          dst.leafState.fill(0);
        }
        copyFast(dst.squeezeBuf, 0, this.squeezeBuf, 0, rate);
        dst.squeezePos = this.squeezePos;
        dst.chunkPos = this.chunkPos;
        dst.chunksDone = this.chunksDone;
        dst.inTree = this.inTree;
        dst.leafActive = this.leafActive;
        dst.finished = this.finished;
        dst.destroyed = this.destroyed;
        if (this.personalization === K12_EMPTY) {
          if (dst.personalization !== K12_EMPTY) dst.personalization.fill(0);
          dst.personalization = K12_EMPTY;
        } else if (
          dst.personalization === K12_EMPTY ||
          dst.personalization.length !== this.personalization.length
        ) {
          if (dst.personalization !== K12_EMPTY) dst.personalization.fill(0);
          dst.personalization = copyBytes(this.personalization);
        } else {
          dst.personalization.set(this.personalization);
        }
        return dst;
      }

      clone(): this {
        return this._cloneInto();
      }
    }

    const hashSync = (msg: Uint8Array, opts?: MergeOpts<Opts, OutputOpts>) => {
      abytes(msg);
      if (opts === undefined) {
        const out = new Uint8Array(outputLen);
        hashOne(msg, K12_EMPTY, out, 0, outputLen);
        return out;
      }
      const outChecked = checkOutputOpts(opts);
      const pers = checkPers(opts as any);
      hashOne(msg, pers, outChecked.out, outChecked.outPos, outChecked.dkLen);
      return outChecked.out;
    };

    const chunksSync = (parts: Uint8Array[], opts = {} as Opts & OutputOpts) => {
      if (!Array.isArray(parts)) throw new Error('expected array of messages');
      for (let i = 0; i < parts.length; i++) abytes(parts[i]);
      const outChecked = checkOutputOpts(opts);
      const pers = checkPers(opts as any);
      hashParts(parts, pers, outChecked.out, outChecked.outPos, outChecked.dkLen);
      return outChecked.out;
    };

    // Finish a single tree-mode message whose `msgLeaves` full leaves have already been hashed
    // into `cvBuffer[cvOff .. cvOff + msgLeaves)` using ONLY `BUFFER[tmpByteOff .. tmpByteOff + halfBytes)`.
    const halfOutBlocks = Math.floor((halfLeaves * K12_CHUNK_LEN) / rate);
    function finishPrehashedMsg(
      msg: Uint8Array,
      pers: Uint8Array,
      persEnc: Uint8Array,
      msgLeaves: number,
      cvOff: number,
      tmpByteOff: number,
      out: Uint8Array,
      dkLen: number
    ): void {
      copyFast(BUFFER, tmpByteOff, msg, 0, K12_CHUNK_LEN);
      BUFFER.set(K12_TREE, tmpByteOff + K12_CHUNK_LEN);
      absorbPartial(0, tmpByteOff, K12_CHUNK_LEN + 8);
      absorbCVs(0, cvOff, msgLeaves);
      let totalLeaves = msgLeaves;
      const tailStart = K12_CHUNK_LEN + msgLeaves * K12_CHUNK_LEN;
      const tailRem = msg.length - tailStart;
      const totalTail = tailRem + pers.length + persEnc.length;
      if (totalTail <= K12_CHUNK_LEN) {
        if (tailRem) copyFast(BUFFER, tmpByteOff, msg, tailStart, tailRem);
        if (pers.length) copyFast(BUFFER, tmpByteOff + tailRem, pers, 0, pers.length);
        BUFFER.set(persEnc, tmpByteOff + tailRem + pers.length);
        absorbLeaf(tmpByteOff, totalTail);
        flushLeaf(0);
        totalLeaves++;
      } else {
        const parts: Uint8Array[] = [];
        if (tailRem) parts.push(msg.subarray(tailStart));
        if (pers.length) parts.push(pers);
        parts.push(persEnc);
        let pIdx = 0;
        let pOff = 0;
        let rem = totalTail;
        while (rem > 0) {
          const take = rem < K12_CHUNK_LEN ? rem : K12_CHUNK_LEN;
          let w = 0;
          while (w < take) {
            const cur = parts[pIdx];
            const avail = cur.length - pOff;
            const n = take - w < avail ? take - w : avail;
            copyFast(BUFFER, tmpByteOff + w, cur, pOff, n);
            w += n;
            pOff += n;
            if (pOff === cur.length) {
              pIdx++;
              pOff = 0;
            }
          }
          absorbLeaf(tmpByteOff, take);
          flushLeaf(0);
          totalLeaves++;
          rem -= take;
        }
      }
      const nEnc = rightEncodeK12(totalLeaves);
      BUFFER.set(nEnc, tmpByteOff);
      BUFFER.set(K12_FINAL, tmpByteOff + nEnc.length);
      absorbPartial(0, tmpByteOff, nEnc.length + 2);
      finalizeSponge(0, 0x06);
      const written = squeezeSlot(0, out, 0, dkLen, tmpByteOff, halfOutBlocks);
      BUFFER.fill(0, tmpByteOff, tmpByteOff + written);
      reset(0, 1, 0, 0);
    }

    const parallelGroups = (msgs: Uint8Array[], pers: Uint8Array, outChecked: ParallelOutput) => {
      const count = msgs.length;
      if (count === 0) return outChecked.out;
      const persEnc = rightEncodeK12(pers.length);
      const sTailLen = pers.length + persEnc.length;
      let i = 0;
      while (i < count) {
        const msgLen = msgs[i].length;
        const sLen = msgLen + sTailLen;
        if (sLen <= K12_CHUNK_LEN && count - i > 1) {
          // SingleNode batch SIMD + threads path for equal-length small messages.
          const blocks = Math.floor(sLen / rate) + 1;
          const strideBytes = blocks * rate;
          const maxGroup = Math.min(
            STATE_CHUNKS.length,
            Math.floor(BUFFER.length / strideBytes),
            count - i
          );
          let groupLen = 1;
          while (groupLen < maxGroup && msgs[i + groupLen].length === msgLen) groupLen++;
          if (groupLen > 1) {
            let written = groupLen * strideBytes;
            try {
              for (let j = 0; j < groupLen; j++) {
                const base = j * strideBytes;
                const m = msgs[i + j];
                if (msgLen) copyFast(BUFFER, base, m, 0, msgLen);
                if (pers.length) copyFast(BUFFER, base + msgLen, pers, 0, pers.length);
                BUFFER.set(persEnc, base + msgLen + pers.length);
                BUFFER.fill(0, base + sLen, base + strideBytes);
                BUFFER[base + sLen] ^= 0x07;
                BUFFER[base + strideBytes - 1] ^= 0x80;
              }
              processParallelSmall(0, groupLen, blocks, blocks);
              let maxW = 0;
              for (let j = 0; j < groupLen; j++) {
                const w = squeezeSlot(j, outChecked.out[i + j], 0, outChecked.dkLen);
                if (w > maxW) maxW = w;
              }
              written = maxW;
            } finally {
              reset(0, groupLen, written, 0);
            }
            i += groupLen;
            continue;
          }
        }
        // Multi-message tree batching: pack full 8 KiB leaves from multiple messages into
        // disjoint half-buffers so workers hash one half while the main thread finishes the
        // previous half and copies the next half.
        const msgLeaves =
          msgLen >= K12_CHUNK_LEN ? Math.floor((msgLen - K12_CHUNK_LEN) / K12_CHUNK_LEN) : 0;
        const perHalf = msgLeaves > 0 ? Math.floor(halfLeaves / msgLeaves) : 0;
        if (perHalf >= 2 && halfLeaves >= 2 && count - i > 1) {
          let runEnd = i + 1;
          while (runEnd < count && msgs[runEnd].length === msgLen) runEnd++;
          if (runEnd - i > 1) {
            let pos = i;
            let curHalf = 0;
            let inFlight = 0;
            let hasPending = false;
            let pendingStart = 0;
            let pendingG = 0;
            let pendingOff = 0;
            let cleanExit = false;
            const useSplit = !!(processLeaves_start && _worker_join);
            try {
              while (pos < runEnd) {
                const g = Math.min(perHalf, runEnd - pos);
                const leafOff = curHalf * halfLeaves;
                const totalLeaves = g * msgLeaves;
                for (let k = 0; k < g; k++) {
                  copyFast(
                    BUFFER,
                    (leafOff + k * msgLeaves) * K12_CHUNK_LEN,
                    msgs[pos + k],
                    K12_CHUNK_LEN,
                    msgLeaves * K12_CHUNK_LEN
                  );
                }
                if (hasPending) {
                  if (inFlight) {
                    _worker_join!(inFlight);
                    inFlight = 0;
                  }
                  const prevStart = pendingStart;
                  const prevG = pendingG;
                  const prevOff = pendingOff;
                  hasPending = false;
                  // Launch current half IMMEDIATELY while finishing previous half in its own half-buffer!
                  if (useSplit && pos + g < runEnd) {
                    inFlight = processLeaves_start!(0, totalLeaves, 1, leafOff);
                    pendingStart = pos;
                    pendingG = g;
                    pendingOff = leafOff;
                    hasPending = true;
                  }
                  const prevByteOff = prevOff * K12_CHUNK_LEN;
                  for (let k = 0; k < prevG; k++) {
                    finishPrehashedMsg(
                      msgs[prevStart + k],
                      pers,
                      persEnc,
                      msgLeaves,
                      prevOff + k * msgLeaves,
                      prevByteOff,
                      outChecked.out[prevStart + k],
                      outChecked.dkLen
                    );
                  }
                  if (!hasPending) {
                    processLeaves(0, totalLeaves, 1, leafOff);
                    const curByteOff = leafOff * K12_CHUNK_LEN;
                    for (let k = 0; k < g; k++) {
                      finishPrehashedMsg(
                        msgs[pos + k],
                        pers,
                        persEnc,
                        msgLeaves,
                        leafOff + k * msgLeaves,
                        curByteOff,
                        outChecked.out[pos + k],
                        outChecked.dkLen
                      );
                    }
                  }
                } else if (useSplit && pos + g < runEnd) {
                  inFlight = processLeaves_start!(0, totalLeaves, 1, leafOff);
                  pendingStart = pos;
                  pendingG = g;
                  pendingOff = leafOff;
                  hasPending = true;
                } else {
                  processLeaves(0, totalLeaves, 1, leafOff);
                  const curByteOff = leafOff * K12_CHUNK_LEN;
                  for (let k = 0; k < g; k++) {
                    finishPrehashedMsg(
                      msgs[pos + k],
                      pers,
                      persEnc,
                      msgLeaves,
                      leafOff + k * msgLeaves,
                      curByteOff,
                      outChecked.out[pos + k],
                      outChecked.dkLen
                    );
                  }
                }
                pos += g;
                curHalf ^= 1;
              }
              if (hasPending) {
                if (inFlight) {
                  _worker_join!(inFlight);
                  inFlight = 0;
                }
                const prevByteOff = pendingOff * K12_CHUNK_LEN;
                for (let k = 0; k < pendingG; k++) {
                  finishPrehashedMsg(
                    msgs[pendingStart + k],
                    pers,
                    persEnc,
                    msgLeaves,
                    pendingOff + k * msgLeaves,
                    prevByteOff,
                    outChecked.out[pendingStart + k],
                    outChecked.dkLen
                  );
                }
              }
              cleanExit = true;
            } finally {
              if (inFlight) _worker_join!(inFlight);
              if (!cleanExit) reset(0, 1, BUFFER.length, maxLeaves);
            }
            i = runEnd;
            continue;
          }
        }
        // Tree-parallel (or single message): saturates SIMD + all threads internally.
        hashOne(msgs[i], pers, outChecked.out[i], 0, outChecked.dkLen);
        i++;
      }
      return outChecked.out;
    };

    const parallelSync = (msgs: Uint8Array[], opts = {} as Opts & HashParallelOpts) => {
      if (!Array.isArray(msgs)) throw new Error('expected array of messages');
      const groupCap = STATE_CHUNKS.length;
      for (let i = 0; i < msgs.length; i += groupCap) {
        const groupLen = Math.min(groupCap, msgs.length - i);
        for (let j = 0; j < groupLen; j++)
          if (!isBytes(msgs[i + j]))
            throw new Error(`expected Uint8Array, got type=${typeof msgs[i + j]}`);
        for (let j = 1; j < groupLen; j++) {
          if (msgs[i + j].length !== msgs[i].length)
            throw new Error('different sizes inside chunk');
        }
      }
      const checked = checkParallelOutput(opts, msgs, outputLen, canXOF, minDkLen);
      const pers = checkPers(opts as any);
      if (!checked.defer) return parallelGroups(msgs, pers, checked);
      const tmp = checked.out.map(() => new Uint8Array(checked.dkLen));
      try {
        parallelGroups(msgs, pers, { dkLen: checked.dkLen, out: tmp });
        for (let i = 0; i < tmp.length; i++) checked.out[i].set(tmp[i]);
        return checked.out;
      } finally {
        for (const d of tmp) d.fill(0);
      }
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
          if (opts === undefined && msg instanceof Uint8Array && msg.length <= shortMaxLen) {
            const len = msg.length;
            if (len) BUFFER.set(msg, 0);
            digestShort(len);
            const out = new Uint8Array(outputLen);
            for (let i = 0; i < outputLen; i++) out[i] = BUFFER[i];
            for (let i = 0; i < wipeWords32; i++) BUF32[i] = 0;
            return out;
          }
          return hashSync(msg, opts as MergeOpts<Opts, OutputOpts>);
        }
      : (msg, opts) => hashSync(msg, opts as MergeOpts<Opts, OutputOpts>);
    hashAsyncImpl = async (msg, opts?: MergeOpts<Opts, OutputOpts> & AsyncRunOpts) =>
      hashRun.async(msg, (opts || {}) as MergeOpts<Opts, OutputOpts> & AsyncRunOpts);
    chunksImpl = (parts, opts = {} as Opts & OutputOpts) => chunksSync(parts, opts);
    chunksAsyncImpl = async (parts, opts?: Opts & OutputOpts & AsyncRunOpts) =>
      chunksRun.async(parts, (opts || {}) as Opts & OutputOpts & AsyncRunOpts);
    parallelImpl = (parts, opts = {} as Opts & HashParallelOpts) => parallelSync(parts, opts);
    parallelAsyncImpl = async (parts, opts?: Opts & HashParallelOpts & AsyncRunOpts) =>
      parallelRun.async(parts, (opts || {}) as Opts & HashParallelOpts & AsyncRunOpts);
    createImpl = (opts = {} as CreateOpts<Opts>) => {
      const raw = (isBytes(opts) ? {} : opts || {}) as CreateOpts<Opts>;
      const length = Object.hasOwn(raw, 'dkLen') ? raw.dkLen : undefined;
      if (length !== undefined) {
        anumber(length, 'opts.dkLen');
        if (length < minDkLen)
          throw new RangeError(`"opts.dkLen" must be >= ${minDkLen}, got ${length}`);
      }
      const pers = checkPers(raw as any);
      return new KTStream(length === undefined ? outputLen : length, pers) as HashStream<Opts>;
    };
  }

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
      streamHash((o) => createImpl(o), outputLen, canXOF, input, opts, minDkLen),
    create: (opts = {} as CreateOpts<Opts>) => createImpl(opts),
    getPlatform: () => platform,
    canXOF: !!canXOF,
    outputLen,
    blockLen: rate,
    oid,
  });
  return Object.freeze(hash) as HashInstance<Opts>;
}

// Universal generic wrapper
export function mkHash<Mod extends HashMod | KTMod, Opts>(
  modFn: () => Mod,
  def_: HashDef<Mod, Opts>,
  platform?: string
): HashInstance<Opts> {
  if (def_.kt) return mkKTHash(modFn as unknown as () => KTMod, def_ as any, platform);
  const def = def_ as HashDef<HashMod, Opts>;
  const { outputLen, blockLen, suffix = 0, init, canXOF, oid, minDkLen = 0 } = def;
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
    const mod = modFn() as HashMod;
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
      let curSuffix = suffix;
      if (length !== undefined) {
        anumber(length, 'opts.dkLen');
        streamOutputLen = length;
        if (streamOutputLen < minDkLen)
          throw new RangeError(`"opts.dkLen" must be >= ${minDkLen}, got ${streamOutputLen}`);
        if (!canXOF && streamOutputLen > outputLen)
          throw new RangeError(`"opts.dkLen" expected <= ${outputLen}, got ${streamOutputLen}`);
      }
      if (init) {
        const i = initialize(maxBlocks, rawOpts, last);
        if (i && i.blocks !== undefined) blocks = i.blocks;
        if (i && i.outputLen !== undefined) streamOutputLen = i.outputLen;
        if (i && i.suffix !== undefined) curSuffix = i.suffix;
      }
      return { blocks, outputLen: streamOutputLen, suffix: curSuffix };
    }
    //  reset(0, 1);
    function processMessage(msg: Uint8Array, blocks: number, curSuffix: number = suffix) {
      // Preloaded blocks from init(): e.g., keyed BLAKE2 writes key||zeros into BUFFER
      // Invariant: these are full blocks, already in BUFFER, and must *not* be treated as 'last'.
      if (blocks > 0) {
        if (msg.length === 0) {
          const padBlocks = padding(0, blocks * blockLen, maxBlocks, 0, blockLen, curSuffix);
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
          padBlocks = padding(0, take, maxBlocks, left, blockLen, curSuffix);
          blocks += padBlocks;
        }
        processBlocks(0, 1, blocks, maxBlocks, blockLen, isLast ? 1 : 0, left, padBlocks, 0);
        pos += take;
      } while (pos < msg.length); // no extra final take=0 pass
    }
    function processMessages(parts: Uint8Array[], blocks: number, curSuffix: number = suffix) {
      // TODO: cleanup, garbage.
      const cap = (chunks * blockLen) | 0; // max bytes per batch
      // total length to keep isLast identical to single-buffer path
      let totalLen = 0;
      for (let k = 0; k < parts.length; k++) totalLen += parts[k].length;
      // Preloaded blocks from init():
      // those are full blocks, already in BUFFER, and must NOT be treated as 'last'.
      if (blocks > 0) {
        if (totalLen === 0) {
          const padBlocks = padding(0, blocks * blockLen, maxBlocks, 0, blockLen, curSuffix);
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
          padBlocks = padding(0, take, maxBlocks, left, blockLen, curSuffix) | 0;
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
      maxBlocks: number,
      curSuffix: number = suffix
    ) {
      const chunks = maxBlocks - 2;
      if (chunks < 1) throw new Error('wrong chunks');
      const totalLen = msg[chunkPos].length;
      // Caller validates per-group size equality before touching module state.
      if (blocks > 0) {
        if (totalLen === 0) {
          // No more message input: do a normal finalization over an empty tail.
          // Keep 'left' consistent with the wrapper contract for take=0: left=0.
          const padBlocks = padding(0, blocks * blockLen, maxBlocks, 0, blockLen, curSuffix);
          for (let j = 1; j < chunkLen; j++) {
            const pb2 = padding(j, blocks * blockLen, maxBlocks, 0, blockLen, curSuffix);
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
              const padBlocks = padding(0, take, maxBlocks, left, blockLen, curSuffix);
              for (let j = 1; j < chunkLen; j++) {
                const pb2 = padding(j, take, maxBlocks, left, blockLen, curSuffix);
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
          padBlocks = padding(0, take, maxBlocks, left, blockLen, curSuffix);
          for (let j = 1; j < chunkLen; j++) {
            const pb2 = padding(j, take, maxBlocks, left, blockLen, curSuffix);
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
      if (bytes === undefined && dkLen < minDkLen)
        throw new RangeError(`"opts.dkLen" must be >= ${minDkLen}, got ${dkLen}`);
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
      private suffix: number;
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
        this.suffix = opts.suffix !== undefined ? opts.suffix : suffix;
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
          padBlocks = padding(0, take, maxBlocks, left, blockLen, this.suffix); // suffix for sha3, nothing for others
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
        dst.suffix = this.suffix;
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
        const { blocks, suffix: curSuffix } = initHash(opts, true);
        processMessage(msg, blocks, curSuffix);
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
        const { blocks, suffix: curSuffix } = initHash(opts, true);
        processMessages(parts, blocks, curSuffix);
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
      const checked = checkParallelOutput(opts, chunks, outputLen, canXOF, minDkLen);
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
              const curSuffix = initRes && initRes.suffix !== undefined ? initRes.suffix : suffix;
              processMessage(chunks[i + j], blocks, curSuffix);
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
          let curSuffix = suffix;
          if (init) {
            reset(0, groupLen, 0, outBlockLen, groupMaxOutBlocks);
            const i = initialize(groupMaxBlocks, opts as any, true);
            if (i && i.blocks !== undefined) blocks = i.blocks;
            if (i && i.suffix !== undefined) curSuffix = i.suffix;
            // Initialization may hash internally; clone its result before processing any lane.
            for (let j = 1; j < groupLen; j++) {
              copyFast(STATE_CHUNKS[j], 0, STATE_CHUNKS[0], 0, STATE_CHUNKS[0].length);
              copyFast(BUFFER, j * groupMaxBlocks * blockLen, BUFFER, 0, blocks * blockLen);
            }
          }
          processMessageParallel(chunks, i, groupLen, blocks, groupMaxBlocks, curSuffix);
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
      const { blocks, outputLen, suffix: curSuffix } = initHash(rawOpts);
      return new StreamHash({
        ...rawOpts,
        streamBufLen: blockLen,
        blocks,
        outputLen,
        suffix: curSuffix,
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
      streamHash((o) => createImpl(o), outputLen, canXOF, input, opts, minDkLen),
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
