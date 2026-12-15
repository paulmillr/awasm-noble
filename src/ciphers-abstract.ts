/**
 * Abstract logic for ciphers.
 * @module
 */
import { cleanFast, copyBytes, copyFast, mkAsync, type AsyncSetup } from './_utils.ts';
import { abytes, isBytes, overlapBytes, type AsyncRunOpts } from './utils.ts';

/** Configured cipher instance with one-shot encrypt/decrypt helpers. */
export type Cipher = {
  /**
   * Encrypt plaintext bytes and optionally write into the provided output buffer.
   * @param plaintext - plaintext bytes to encrypt.
   * @param output - optional destination buffer for ciphertext bytes.
   * @returns Ciphertext bytes.
   */
  encrypt(plaintext: Uint8Array, output?: Uint8Array): Uint8Array;
  /**
   * Decrypt ciphertext bytes and optionally write into the provided output buffer.
   * @param ciphertext - ciphertext bytes to decrypt.
   * @param output - optional destination buffer for plaintext bytes.
   * @returns Plaintext bytes.
   */
  decrypt(ciphertext: Uint8Array, output?: Uint8Array): Uint8Array;
};
/** Cipher constructor plus metadata exposed on public wrappers. */
export type CipherFactory = ((key: Uint8Array, ...args: unknown[]) => Cipher) & {
  blockSize: number;
  blockLen: number;
  nonceLength?: number;
  tagLength?: number;
  withAAD?: true;
  varSizeNonce?: boolean;
  getPlatform: () => string | undefined;
};

export type CipherParams = {
  blockSize?: number;
  blockLen: number;
  nonceLength?: number;
  tagLength?: number;
  withAAD?: true;
  varSizeNonce?: boolean;
};

export type CipherOpts = {
  disablePadding?: boolean;
};

export type CipherStream = {
  update(data: Uint8Array, output?: Uint8Array): Uint8Array;
  finish(tag?: Uint8Array): { data: Uint8Array; tag?: Uint8Array };
  destroy(): void;
  _cloneInto(to?: CipherStream): CipherStream;
  clone(): CipherStream;
};

type Dir = 'encrypt' | 'decrypt';

type CipherMod = {
  readonly segments: {
    readonly buffer: Uint8Array;
    readonly state: Uint8Array;
  };
  reset(maxWritten: number): void;
  encryptBlocks(blocks: number, isLast: number, left: number, round?: number): void;
  decryptBlocks(blocks: number, isLast: number, left: number, round?: number): void;
  encryptBlocksStart?(bufOff: number, blocks: number): number;
  encryptBlocksJoin?(
    mask: number,
    bufOff: number,
    blocks: number,
    isLast: number,
    left: number
  ): void;
  decryptBlocksStart?(bufOff: number, blocks: number): number;
  decryptBlocksJoin?(
    mask: number,
    bufOff: number,
    blocks: number,
    isLast: number,
    left: number
  ): void;
  _worker_join?(mask: number): void;
  aadBlocks?(blocks: number, isLast: number, left: number): void;
  addPadding?(take: number, left: number, blockLen: number): number;
  verifyPadding?(take: number, blockLen: number): number;
};

/** Low-level cipher definition consumed by {@link mkCipher}. */
export type CipherDef<Mod> = CipherParams & {
  tagLeft?: boolean;
  dataOffset?: number;
  exactOutput?: boolean;
  padding?: boolean;
  multiPass?: number;
  multiPassResult?: boolean | { encrypt?: boolean; decrypt?: boolean };
  multiPassOut?: { encrypt?: number; decrypt?: number };
  tagError?: string;
  lengthError?: string;
  lengthErrorEnc?: string;
  lengthErrorDec?: string;
  lengthLimitEnc?: (len: number) => void;
  lengthLimitDec?: (len: number) => void;
  /** Payload bytes available from the initial counter, excluding any tag. */
  counterLimit?: (args: unknown[]) => number;
  counterError?: string;
  padError?: string;
  emptyError?: string;
  noOverlap?: boolean;
  noOutput?: boolean;
  noStream?: boolean;
  validate?: (key: Uint8Array, ...args: unknown[]) => void;
  init: (
    mod: Mod,
    dir: Dir,
    key: Uint8Array,
    ...args: unknown[]
  ) => void | {
    disablePadding?: boolean;
  };
  getTag?: (mod: Mod) => Uint8Array;
};

const getOutput = (len: number, out?: Uint8Array, exact = false): Uint8Array => {
  if (out === undefined) return new Uint8Array(len);
  abytes(out, undefined, 'output');
  if (exact && out.length !== len)
    throw new Error('"output" expected Uint8Array of length ' + len + ', got: ' + out.length);
  if (out.length < len) throw new Error('output is too small');
  return out as Uint8Array;
};

const equalBytes = (a: Uint8Array, b: Uint8Array) => {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
};

export const mkCipher = <Mod extends CipherMod>(
  modFn: () => Mod,
  def_: CipherDef<Mod>,
  platform?: string
): CipherFactory => {
  const def = def_ as CipherDef<Mod>;
  let mod: Mod | undefined;
  let BUFFER: Uint8Array;
  let STATE: Uint8Array;
  let maxBlocks = 0;
  const { blockLen, tagLength, tagLeft, padding, noStream } = def;
  const multiPass = def.multiPass || 0;
  const multiPassResult = def.multiPassResult;
  const multiPassOut = def.multiPassOut;
  const hasTag = !!tagLength;
  const lengthError = (dir: Dir) =>
    def.lengthError || (dir === 'encrypt' ? def.lengthErrorEnc : def.lengthErrorDec);
  const padError = () => def.padError || def.lengthError || 'invalid padding';
  const emptyError = () => def.emptyError || def.padError || def.lengthError || 'invalid padding';
  const passResult = (dir: Dir) => {
    if (multiPassResult && typeof multiPassResult === 'object')
      return !!(multiPassResult as { encrypt?: boolean; decrypt?: boolean })[dir];
    return !!multiPassResult;
  };
  const lazyInit = () => {
    if (mod) return;
    mod = modFn();
    const bufAny = mod.segments.buffer as Uint8Array | Uint32Array;
    BUFFER =
      bufAny instanceof Uint8Array
        ? bufAny
        : new Uint8Array(bufAny.buffer, bufAny.byteOffset, bufAny.byteLength);
    STATE = mod.segments.state;
    maxBlocks = Math.floor(BUFFER.length / blockLen);
    if (maxBlocks < 1) throw new Error('blockLen is too large for buffer');
  };
  const reset = (maxWritten: number) => {
    if (!mod) throw new Error('missing module');
    mod.reset(maxWritten);
  };
  const runBlocks = (dir: Dir, blocks: number, isLast: number, left: number, round?: number) => {
    if (!mod) throw new Error('missing module');
    if (dir === 'encrypt') mod.encryptBlocks(blocks, isLast, left, round);
    else mod.decryptBlocks(blocks, isLast, left, round);
  };
  const getTag = (): Uint8Array => {
    if (!def.getTag) throw new Error('missing getTag');
    return def.getTag(mod as Mod);
  };
  const initCipher = (dir: Dir, key: Uint8Array, args: unknown[]) => {
    if (!mod) throw new Error('missing module');
    const res = def.init(mod, dir, key, ...args);
    if (!padding || !res || typeof res !== 'object') return false;
    return !!(res as { disablePadding?: boolean }).disablePadding;
  };
  const process = (
    dir: Dir,
    data: Uint8Array,
    output: Uint8Array | undefined,
    key: Uint8Array,
    args: unknown[]
  ): Uint8Array => {
    // Borrowed key/nonce views may change after the factory validates them.
    if (def.validate) def.validate(key, ...args);
    if (dir === 'encrypt') def.lengthLimitEnc?.(data.length);
    else def.lengthLimitDec?.(data.length);
    const payloadLen = data.length - (dir === 'decrypt' ? tagLength || 0 : 0);
    if (def.counterLimit && payloadLen > def.counterLimit(args))
      throw new Error(def.counterError || 'counter overflow');
    let overlapCopy: Uint8Array | undefined;
    const cleanInput = () => {
      if (!overlapCopy) return;
      cleanFast(overlapCopy);
      overlapCopy = undefined;
    };
    // Avoid overlapping input/output corrupting tags or ciphertext in-place.
    if (output && overlapBytes(data, output)) {
      if (def.noOverlap) throw new Error('input and output cannot overlap');
      overlapCopy = copyBytes(data);
      data = overlapCopy;
    }
    // initCipher writes key material into module memory; any validation error after this point
    // must still trigger a reset, otherwise zero-check will catch the leaked state.
    const disablePadding = initCipher(dir, key, args);
    try {
      if (padding && hasTag) throw new Error('padding with tag is not supported');
      const tagLen = tagLength || 0;
      let msg = data;
      let passedTag: Uint8Array | undefined;
      if (hasTag && dir === 'decrypt') {
        if (data.length < tagLen) throw new Error(lengthError('decrypt') || 'invalid data length');
        if (tagLeft) {
          passedTag = data.subarray(0, tagLen);
          msg = data.subarray(tagLen);
        } else {
          passedTag = data.subarray(data.length - tagLen);
          msg = data.subarray(0, data.length - tagLen);
        }
      }
      if (!mod) throw new Error('missing module');
      const m = mod;
      if (multiPass && def.dataOffset)
        throw new Error('multiPass with dataOffset is not supported');
      if (multiPass) {
        if (padding && dir === 'decrypt' && !disablePadding && msg.length % blockLen !== 0)
          throw new Error(lengthError('decrypt') || 'invalid data length');
        if (padding && dir === 'decrypt' && !disablePadding && msg.length === 0)
          throw new Error(emptyError());
        if (padding && disablePadding && msg.length % blockLen !== 0)
          throw new Error(lengthError(dir) || 'invalid data length');
        const rem = msg.length % blockLen;
        const pad =
          padding && dir === 'encrypt' && !disablePadding
            ? rem === 0
              ? blockLen
              : blockLen - rem
            : 0;
        const cipherOutLen = msg.length + pad;
        const tagPrefix = dir === 'encrypt' && tagLeft ? tagLen : 0;
        const tagSuffix = dir === 'encrypt' && hasTag && !tagLeft ? tagLen : 0;
        const outLen = tagPrefix + cipherOutLen + tagSuffix;
        const out = getOutput(outLen || 0, output, !!def.exactOutput);
        if (hasTag && dir === 'decrypt') {
          if (!passedTag) throw new Error(def.tagError || 'invalid tag');
          const tagSeg = (m as any).segments?.['state.tag'] as Uint8Array | undefined;
          if (tagSeg) tagSeg.set(passedTag);
        }
        const useResult = passResult(dir);
        const outRound =
          multiPassOut && typeof multiPassOut === 'object' && multiPassOut[dir] !== undefined
            ? (multiPassOut[dir] as number)
            : multiPass - 1;
        const workOwned = useResult && multiPass > 1;
        const work = workOwned
          ? new Uint8Array(cipherOutLen)
          : out.subarray(tagPrefix, tagPrefix + cipherOutLen);
        const work2Owned = useResult ? multiPass > 2 : true;
        const work2 = work2Owned
          ? new Uint8Array(cipherOutLen)
          : useResult && multiPass > 1
            ? work
            : new Uint8Array(cipherOutLen);
        const runPass = (
          input: Uint8Array,
          output: Uint8Array,
          round: number,
          applyPadding: boolean,
          applyVerify: boolean
        ) => {
          let pos = 0;
          let outPos = 0;
          let maxWritten = 0;
          let lastBytes = 0;
          let processed = false;
          while (pos < input.length) {
            const remaining = input.length - pos;
            const isLast = remaining <= maxBlocks * blockLen ? 1 : 0;
            // Keep at least one full block in the final chunk for multi-pass modes (e.g. AES-SIV
            // S2V xorend) so messages > maxBlocks * blockLen never end with a 1..15 byte last chunk.
            const blocks = isLast
              ? Math.ceil(remaining / blockLen)
              : maxBlocks > 1 && remaining - maxBlocks * blockLen < blockLen
                ? maxBlocks - 1
                : maxBlocks;
            const take = remaining < blocks * blockLen ? remaining : blocks * blockLen;
            const left = blocks * blockLen - take;
            if (take) copyFast(BUFFER, 0, input, pos, take);
            if (left) BUFFER.fill(0, take, take + left);
            let padBlocks = 0;
            if (isLast && applyPadding) {
              if (!m.addPadding) throw new Error('missing padding');
              padBlocks = m.addPadding(take, left, blockLen);
            }
            const padApplied = applyPadding;
            const totalBlocks = blocks + padBlocks;
            runBlocks(dir, totalBlocks, isLast, padApplied ? 0 : left, round);
            const bytes = padApplied
              ? totalBlocks * blockLen
              : padBlocks
                ? totalBlocks * blockLen
                : take;
            if (bytes) {
              copyFast(output, outPos, BUFFER, 0, bytes);
              maxWritten = Math.max(maxWritten, totalBlocks * blockLen);
              outPos += bytes;
            }
            if (isLast) lastBytes = bytes;
            pos += take;
            processed = processed || totalBlocks > 0 || isLast === 1;
            if (isLast) break;
          }
          if (!processed) runBlocks(dir, 0, 1, 0, round);
          if (applyVerify) {
            if (!m.verifyPadding) throw new Error('missing padding');
            const pad = m.verifyPadding(lastBytes, blockLen);
            if (pad > blockLen || pad === 0) {
              if (outPos) cleanFast(output, outPos);
              throw new Error(padError());
            }
            return [outPos - pad, maxWritten] as const;
          }
          return [outPos, maxWritten] as const;
        };
        let cur = msg;
        let outPos = 0;
        let outTouched = 0;
        let maxWritten = 0;
        try {
          for (let round = 0; round < multiPass; round++) {
            const hasPadding = !!padding;
            const applyPadding = hasPadding && dir === 'encrypt' && !disablePadding && round === 0;
            const applyVerify =
              hasPadding && dir === 'decrypt' && !disablePadding && round === multiPass - 1;
            const writeOut = round === outRound;
            const target = writeOut
              ? out.subarray(tagPrefix)
              : useResult
                ? round % 2 === 0
                  ? work
                  : work2
                : work2;
            const res = runPass(cur, target, round, applyPadding, applyVerify);
            outPos = res[0];
            maxWritten = Math.max(maxWritten, res[1]);
            if (writeOut) outTouched = Math.max(outTouched, tagPrefix + res[0]);
            if (round !== multiPass - 1 && useResult) cur = target;
          }
          if (hasTag) {
            const tag = getTag();
            if (dir === 'encrypt') {
              if (tagLeft) copyFast(out, 0, tag, 0, tagLen);
              else copyFast(out, tagPrefix + cipherOutLen, tag, 0, tagLen);
            } else if (!equalBytes(tag, passedTag as Uint8Array)) {
              // Optional output buffers are scratch space.
              // Earlier decrypt passes may have written candidate plaintext, so clear the
              // touched prefix before surfacing invalid-tag failure.
              if (outTouched) cleanFast(out, outTouched);
              throw new Error(def.tagError || 'invalid tag');
            }
          }
          cleanInput();
          const finalLen = tagPrefix + outPos + tagSuffix;
          return finalLen === out.length ? out : out.subarray(0, finalLen);
        } finally {
          if (work2Owned && work2 !== work) cleanFast(work2);
          if (workOwned) cleanFast(work);
          reset(maxWritten);
        }
      }
      if (padding && dir === 'decrypt' && !disablePadding && msg.length % blockLen !== 0)
        throw new Error(lengthError('decrypt') || 'invalid data length');
      if (padding && dir === 'decrypt' && !disablePadding && msg.length === 0)
        throw new Error(emptyError());
      if (padding && disablePadding && msg.length % blockLen !== 0)
        throw new Error(lengthError(dir) || 'invalid data length');
      const rem = msg.length % blockLen;
      const pad =
        padding && dir === 'encrypt' && !disablePadding
          ? rem === 0
            ? blockLen
            : blockLen - rem
          : 0;
      const cipherOutLen = msg.length + pad;
      const tagPrefix = dir === 'encrypt' && tagLeft ? tagLen : 0;
      const tagSuffix = dir === 'encrypt' && hasTag && !tagLeft ? tagLen : 0;
      const outLen = tagPrefix + cipherOutLen + tagSuffix;
      const out = getOutput(outLen || 0, output, !!def.exactOutput);
      let pos = 0;
      let outPos = 0;
      let outTouched = 0;
      let maxWritten = 0;
      let lastBytes = 0;
      let processed = false;
      const dataOffset = def.dataOffset || 0;
      let offsetUsed = false;
      const nextOffset = () => {
        if (!offsetUsed && dataOffset) {
          offsetUsed = true;
          return dataOffset;
        }
        return 0;
      };
      try {
        const startBlocks = dir === 'encrypt' ? m.encryptBlocksStart : m.decryptBlocksStart;
        const joinBlocks = dir === 'encrypt' ? m.encryptBlocksJoin : m.decryptBlocksJoin;
        const halfBlocks =
          Math.min(maxBlocks >> 1, Math.floor((2.5 * 1024 * 1024) / blockLen)) & ~3;
        const halfBytes = halfBlocks * blockLen;
        if (
          typeof m._worker_join === 'function' &&
          startBlocks &&
          joinBlocks &&
          !dataOffset &&
          halfBlocks >= 64 &&
          msg.length > halfBytes
        ) {
          // Leave the final chunk for the standard offset-0 loop whenever PKCS#7 padding runs,
          // keeping every pipelined chunk aligned to whole cipher blocks.
          const needPadFinal = !!(padding && !disablePadding);
          const pipeLimit = needPadFinal
            ? Math.floor((msg.length - halfBytes) / blockLen) * blockLen
            : msg.length;
          let hasPending = false;
          let pendingMask = 0;
          let pendingBlocks = 0;
          let pendingBufOff = 0;
          let pendingBytes = 0;
          let pendingIsLast = 0;
          let pendingLeft = 0;
          let curHalf = 0;
          try {
            while (pos < pipeLimit) {
              const remaining = pipeLimit - pos;
              const take = remaining < halfBytes ? remaining : halfBytes;
              const isLast = !needPadFinal && pos + take === msg.length ? 1 : 0;
              const blocks = Math.ceil(take / blockLen);
              const left = blocks * blockLen - take;
              const bufBlockOff = curHalf * halfBlocks;
              const bufByteOff = bufBlockOff * blockLen;
              copyFast(BUFFER, bufByteOff, msg, pos, take);
              let prevBytes = 0;
              let prevByteOff = 0;
              if (hasPending) {
                joinBlocks(pendingMask, pendingBufOff, pendingBlocks, pendingIsLast, pendingLeft);
                hasPending = false;
                pendingMask = 0;
                prevBytes = pendingBytes;
                prevByteOff = pendingBufOff * blockLen;
              }
              pendingMask = startBlocks(bufBlockOff, blocks);
              hasPending = true;
              pendingBlocks = blocks;
              pendingBufOff = bufBlockOff;
              pendingBytes = take;
              pendingIsLast = isLast;
              pendingLeft = left;
              maxWritten = Math.max(maxWritten, bufByteOff + blocks * blockLen);
              if (prevBytes) {
                copyFast(out, tagPrefix + outPos, BUFFER, prevByteOff, prevBytes);
                outTouched = Math.max(outTouched, tagPrefix + outPos + prevBytes);
                outPos += prevBytes;
              }
              pos += take;
              curHalf ^= 1;
              processed = true;
            }
            if (hasPending) {
              joinBlocks(pendingMask, pendingBufOff, pendingBlocks, pendingIsLast, pendingLeft);
              hasPending = false;
              pendingMask = 0;
              copyFast(out, tagPrefix + outPos, BUFFER, pendingBufOff * blockLen, pendingBytes);
              outTouched = Math.max(outTouched, tagPrefix + outPos + pendingBytes);
              outPos += pendingBytes;
              if (pendingIsLast) lastBytes = pendingBytes;
            }
          } finally {
            if (hasPending && pendingMask) m._worker_join(pendingMask);
          }
        }
        while (pos < msg.length) {
          const remaining = msg.length - pos;
          const off = nextOffset();
          let maxHere = off ? 1 : maxBlocks;
          let capacity = off ? blockLen - off : maxHere * blockLen;
          if (
            !off &&
            padding &&
            dir === 'encrypt' &&
            !disablePadding &&
            maxHere === maxBlocks &&
            maxBlocks > 1 &&
            remaining === capacity
          ) {
            // Leave room for a full padding block when the input fills the buffer exactly.
            maxHere -= 1;
            capacity = maxHere * blockLen;
          }
          const isLast = remaining <= capacity ? 1 : 0;
          const blocks = isLast ? Math.ceil(remaining / blockLen) : maxHere;
          const blockBytes = off ? blockLen - off : blocks * blockLen;
          const take = remaining < blockBytes ? remaining : blockBytes;
          const leftPad = off ? blockLen - off - take : 0;
          const left = off ? blockLen - take : blocks * blockLen - take;
          if (off) BUFFER.fill(0, 0, off);
          if (take) copyFast(BUFFER, off, msg, pos, take);
          if (leftPad) BUFFER.fill(0, off + take, off + take + leftPad);
          let padBlocks = 0;
          if (isLast && padding && dir === 'encrypt' && !disablePadding) {
            if (!m.addPadding) throw new Error('missing padding');
            padBlocks = m.addPadding(take, left, blockLen);
          }
          // Ensure PKCS#7 bytes are encrypted/emitted as full blocks.
          const padApplied = padding && dir === 'encrypt' && !disablePadding;
          const totalBlocks = blocks + padBlocks;
          runBlocks(dir, totalBlocks, isLast, padApplied ? 0 : left, -1);
          const bytes = padApplied
            ? totalBlocks * blockLen
            : padBlocks
              ? totalBlocks * blockLen
              : take;
          if (bytes) {
            copyFast(out, tagPrefix + outPos, BUFFER, off, bytes);
            maxWritten = Math.max(maxWritten, off + totalBlocks * blockLen);
            outTouched = Math.max(outTouched, tagPrefix + outPos + bytes);
            outPos += bytes;
          }
          if (isLast) lastBytes = bytes;
          pos += take;
          processed = processed || totalBlocks > 0 || isLast === 1;
          if (isLast) break;
        }
        if (!processed) {
          if (padding && dir === 'encrypt' && !disablePadding) {
            // Empty plaintext still emits a full padding block.
            if (!m.addPadding) throw new Error('missing padding');
            const padBlocks = m.addPadding(0, 0, blockLen);
            runBlocks(dir, padBlocks, 1, 0, -1);
            const bytes = padBlocks * blockLen;
            if (bytes) {
              copyFast(out, tagPrefix + outPos, BUFFER, 0, bytes);
              maxWritten = Math.max(maxWritten, bytes);
              outTouched = Math.max(outTouched, tagPrefix + outPos + bytes);
              outPos += bytes;
            }
          } else {
            runBlocks(dir, 0, 1, 0, -1);
          }
        }
        if (padding && dir === 'decrypt' && !disablePadding) {
          if (!m.verifyPadding) throw new Error('missing padding');
          const pad = m.verifyPadding(lastBytes, blockLen);
          if (pad > blockLen || pad === 0) {
            if (outTouched) cleanFast(out, outTouched);
            throw new Error(padError());
          }
          outPos -= pad;
        }
        if (hasTag) {
          const tag = getTag();
          if (dir === 'encrypt') {
            if (tagLeft) copyFast(out, 0, tag, 0, tagLen);
            else copyFast(out, tagPrefix + cipherOutLen, tag, 0, tagLen);
          } else if (!equalBytes(tag, passedTag as Uint8Array)) {
            // Optional output buffers are scratch space.
            // Earlier decrypt passes may have written candidate plaintext, so clear the
            // touched prefix before surfacing invalid-tag failure.
            if (outTouched) cleanFast(out, outTouched);
            throw new Error(def.tagError || 'invalid tag');
          }
        }
        cleanInput();
        const finalLen = tagPrefix + outPos + tagSuffix;
        return finalLen === out.length ? out : out.subarray(0, finalLen);
      } finally {
        reset(maxWritten);
      }
    } catch (e) {
      cleanInput();
      reset(0);
      throw e;
    }
  };
  class StreamCipher implements CipherStream {
    private buf: Uint8Array;
    private pos: number;
    private state: Uint8Array;
    private finished: boolean;
    private destroyed: boolean;
    private dir: Dir;
    private remaining: number;
    private disablePadding: boolean;
    private offsetUsed: boolean;
    constructor(dir: Dir, key: Uint8Array, args: unknown[]);
    constructor(from: StreamCipher);
    constructor(dir: Dir | StreamCipher, key?: Uint8Array, args: unknown[] = []) {
      this.finished = false;
      this.destroyed = false;
      this.offsetUsed = false;
      // At most a partial block plus the last full block for padded decryption.
      this.buf = new Uint8Array(blockLen * 2);
      this.pos = 0;
      if (dir instanceof StreamCipher) {
        this.dir = dir.dir;
        this.remaining = dir.remaining;
        this.disablePadding = dir.disablePadding;
        this.state = copyBytes(dir.state);
        return;
      }
      if (!mod || !key) throw new Error('missing module or key');
      def.validate?.(key, ...args);
      this.dir = dir;
      this.remaining = def.counterLimit?.(args) ?? Infinity;
      this.disablePadding = initCipher(dir, key, args);
      this.state = copyBytes(STATE);
      mod.reset(0);
    }
    private _restoreState() {
      copyFast(STATE, 0, this.state, 0, STATE.length);
    }
    private _saveState() {
      copyFast(this.state, 0, STATE, 0, STATE.length);
    }
    update(data: Uint8Array, output?: Uint8Array): Uint8Array {
      abytes(data);
      if (this.destroyed) throw new Error('Cipher instance has been destroyed');
      if (this.finished) throw new Error('Cipher#finish() has already been called');
      if (data.length > this.remaining) throw new Error(def.counterError || 'counter overflow');
      const holdLast = padding && !this.disablePadding && this.dir === 'decrypt' ? blockLen : 0;
      // XSalsa20-Poly1305 reserves the first 32 keystream bytes for the MAC key.
      let off = this.offsetUsed ? 0 : def.dataOffset || 0;
      const total = this.pos + data.length;
      const blocks = Math.floor((total + off - holdLast) / blockLen);
      const outLen = Math.max(0, blocks * blockLen - off);
      // Raw streams also accept the previous exact buffer size, including the pending tail.
      const out = getOutput(outLen, output, !!def.exactOutput && output?.length !== total);
      // An earlier partial block can put writes ahead of reads even for identical views.
      const overlaps = !!(output && overlapBytes(data, out));
      if (overlaps && def.noOverlap) throw new Error('input and output cannot overlap');
      const copy =
        overlaps && out.byteOffset + this.pos > data.byteOffset ? copyBytes(data) : undefined;
      if (copy) data = copy;
      let msgPos = 0;
      let maxWritten = 0;
      try {
        if (outLen) this._restoreState();
        for (let outPos = 0; outPos < outLen;) {
          const take = off ? blockLen - off : Math.min(maxBlocks * blockLen, outLen - outPos);
          const buffered = Math.min(take, this.pos);
          if (off) BUFFER.fill(0, 0, off);
          copyFast(BUFFER, off, this.buf, 0, buffered);
          copyFast(BUFFER, off + buffered, data, msgPos, take - buffered);
          msgPos += take - buffered;
          this.pos -= buffered;
          if (this.pos) this.buf.copyWithin(0, buffered, buffered + this.pos);
          maxWritten = Math.max(maxWritten, off + take);
          runBlocks(this.dir, (off + take) / blockLen, 0, off, -1);
          copyFast(out, outPos, BUFFER, off, take);
          outPos += take;
          if (off) this.offsetUsed = true;
          off = 0;
        }
        const leftover = data.length - msgPos;
        copyFast(this.buf, this.pos, data, msgPos, leftover);
        this.pos += leftover;
        this.remaining -= data.length;
        if (outLen) this._saveState();
        return out.subarray(0, outLen);
      } finally {
        if (copy) cleanFast(copy);
        if (outLen) reset(maxWritten);
      }
    }
    finish(tag?: Uint8Array): { data: Uint8Array; tag?: Uint8Array } {
      if (this.destroyed) throw new Error('Cipher instance has been destroyed');
      if (this.finished) throw new Error('Cipher#finish() has already been called');
      this.finished = true;
      if (padding && (this.disablePadding || this.dir === 'decrypt') && this.pos % blockLen)
        throw new Error(lengthError(this.dir) || 'invalid data length');
      this._restoreState();
      if (!mod) throw new Error('missing module');
      const m = mod;
      // update() leaves at most one block after the alignment check above.
      const off = this.pos && !this.offsetUsed ? def.dataOffset || 0 : 0;
      let blocks = this.pos ? 1 : 0;
      let left = blocks * blockLen - this.pos;
      let tagOut: Uint8Array | undefined;
      try {
        if (this.pos) {
          if (left) BUFFER.fill(0, 0, blockLen);
          copyFast(BUFFER, off, this.buf, 0, this.pos);
        }
        if (padding && !this.disablePadding && this.dir === 'encrypt') {
          if (!m.addPadding) throw new Error('missing padding');
          blocks += m.addPadding(this.pos, left, blockLen);
          left = 0;
        }
        runBlocks(this.dir, blocks, 1, left, -1);
        let outLen = blocks * blockLen - left;
        if (padding && !this.disablePadding && this.dir === 'decrypt') {
          if (!m.verifyPadding) throw new Error('missing padding');
          if (!outLen) throw new Error(emptyError());
          const pad = m.verifyPadding(outLen, blockLen);
          if (pad < 1 || pad > blockLen) throw new Error(padError());
          outLen -= pad;
        }
        // tagFinish can reuse BUFFER for the length block.
        const data = copyBytes(BUFFER.subarray(off, off + outLen));
        if (hasTag) {
          const computed = getTag();
          if (this.dir === 'encrypt') tagOut = copyBytes(computed.subarray(0, tagLength));
          else if (!tag || !equalBytes(computed, tag)) {
            data.fill(0);
            throw new Error(def.tagError || 'invalid tag');
          }
        }
        return { data, tag: tagOut };
      } finally {
        reset(Math.max(blocks * blockLen, tagLength || 0));
      }
    }
    destroy(): void {
      this.destroyed = true;
      cleanFast(this.state);
      cleanFast(this.buf);
    }
    _cloneInto(to?: CipherStream): CipherStream {
      if (this.destroyed) throw new Error('Cipher instance has been destroyed');
      const dst = to || new StreamCipher(this);
      if (!(dst instanceof StreamCipher)) throw new Error('wrong instance');
      if (dst.buf.length !== this.buf.length) throw new Error('wrong buffer length');
      if (this.pos) copyFast(dst.buf, 0, this.buf, 0, this.pos);
      dst.pos = this.pos;
      if (to) {
        if (dst.state.length !== this.state.length) throw new Error('wrong state length');
        copyFast(dst.state, 0, this.state, 0, this.state.length);
        dst.dir = this.dir;
        dst.remaining = this.remaining;
        dst.disablePadding = this.disablePadding;
      }
      dst.offsetUsed = this.offsetUsed;
      dst.finished = !!this.finished;
      dst.destroyed = !!this.destroyed;
      return dst;
    }
    clone(): CipherStream {
      return this._cloneInto();
    }
  }
  const cipherFactory = ((key: Uint8Array, ...args: unknown[]) => {
    lazyInit();
    abytes(key);
    if (def.nonceLength !== undefined) {
      const nonce = args[0] as Uint8Array;
      abytes(nonce, def.varSizeNonce ? undefined : def.nonceLength, 'nonce');
    }
    const aadStart = def.nonceLength !== undefined ? 1 : 0;
    // No-AAD constructors otherwise silently ignore byte args meant as AAD.
    if (!def.withAAD) {
      for (let i = aadStart; i < args.length; i++)
        if (isBytes(args[i])) throw new Error('AAD not supported');
    }
    // AES-SIV accepts a vector of AAD components. Nonce-based AEADs accept one.
    if (def.withAAD && def.nonceLength !== undefined && args.length > aadStart + 1)
      throw new TypeError('AAD expected as a single argument');
    if (def.withAAD && args[aadStart] !== undefined)
      abytes(args[aadStart] as Uint8Array, undefined, 'AAD');
    if (def.validate) def.validate(key, ...args);
    let used = false;
    const make = (dir: Dir) => {
      const fn = (data: Uint8Array, output?: Uint8Array) => {
        abytes(data);
        if (output !== undefined && def.noOutput) throw new Error('cipher output not supported');
        if (dir === 'encrypt') {
          if (used) throw new Error('cannot encrypt() twice with same key + nonce');
          used = true;
        }
        return process(dir, data, output, key, args);
      };
      let run:
        | ReturnType<
            typeof mkAsync<
              [Uint8Array, Uint8Array | undefined, AsyncRunOpts | undefined],
              Uint8Array
            >
          >
        | undefined;
      Object.assign(fn, {
        async: (data: Uint8Array, output?: Uint8Array, opts?: AsyncRunOpts) =>
          (
            run ||
            (run = mkAsync(function* (
              setup: AsyncSetup,
              data: Uint8Array,
              output?: Uint8Array,
              opts?: AsyncRunOpts
            ) {
              const setupMode = setup as AsyncSetup & { isAsync?: boolean };
              if (!setupMode.isAsync && !opts?.onProgress) return fn(data, output);
              const tick = !setupMode.isAsync
                ? !opts?.onProgress
                  ? (setupMode({ total: 0 }), (_inc?: number) => false)
                  : setupMode({ total: data.length, onProgress: opts.onProgress })
                : setupMode({
                    total: data.length,
                    asyncTick: opts?.asyncTick,
                    onProgress: opts?.onProgress,
                    nextTick: opts?.nextTick,
                    stateBytes: STATE.length,
                    save: (state) => state.set(STATE),
                    restore: (state) => STATE.set(state),
                  });
              const out = fn(data, output);
              if ((setupMode.isAsync || !!opts?.onProgress) && tick(data.length)) yield;
              return out;
            }))
          ).async(data, output, opts),
        create: () => {
          if (noStream) throw new Error('streaming is not supported');
          return new StreamCipher(dir, key, args);
        },
      });
      return fn;
    };
    return { encrypt: make('encrypt'), decrypt: make('decrypt') } as Cipher;
  }) as CipherFactory;
  Object.assign(cipherFactory, {
    blockSize: def.blockLen,
    blockLen: def.blockLen,
    nonceLength: def.nonceLength,
    tagLength: def.tagLength,
    varSizeNonce: def.varSizeNonce,
    getPlatform: () => platform,
  });
  if (def.withAAD) cipherFactory.withAAD = true;
  return Object.freeze(cipherFactory) as CipherFactory;
};
