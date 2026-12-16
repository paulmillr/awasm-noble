/**
 * Internal utilities shared across post-quantum modules (ML-KEM, ML-DSA, SLH-DSA, Falcon).
 * Zero runtime dependencies outside @awasm/noble.
 * @module
 */
import type { HashInstance } from './hashes-abstract.ts';
import {
  abytes as abytesBase,
  anumber,
  concatBytes,
  isBytes,
  isLE,
  type TypedArray,
} from './utils.ts';

/** Hash function accepted by prehash helpers (`@awasm/noble` or `@noble/hashes`-compatible). */
export type CHash =
  | HashInstance<any>
  | {
      (msg: Uint8Array, opts?: any): Uint8Array;
      outputLen: number;
      blockLen: number;
      oid?: Uint8Array;
      create(opts?: any): any;
    };

const _u8ByteLengthGetter: (this: Uint8Array) => number = /* @__PURE__ */ (() =>
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength')!
    .get!)();
const _u8SubarrayMethod: (this: Uint8Array, start?: number, end?: number) => Uint8Array =
  /* @__PURE__ */ (() => Object.getPrototypeOf(Uint8Array.prototype).subarray)();

/** Reads intrinsic `[[ByteLength]]` of a real `Uint8Array` (rejecting `Proxy` and forged `.length`). */
export function _u8ByteLength(value: Uint8Array): number {
  return _u8ByteLengthGetter.call(value);
}

/** Slices a `Uint8Array` via intrinsic `%TypedArray%.prototype.subarray` without subclass overrides. */
export function _u8Subarray(value: Uint8Array, start?: number, end?: number): Uint8Array {
  return _u8SubarrayMethod.call(value, start, end);
}

/** Hardened `abytes`: validates `Uint8Array`, rejects `Proxy` wrappers and forged `.length`. */
export function abytes(
  value: Uint8Array,
  length?: number,
  title: string = ''
): Uint8Array<ArrayBuffer> {
  abytesBase(value, length, title);
  let realLen: number;
  try {
    realLen = _u8ByteLengthGetter.call(value);
  } catch {
    const prefix = title ? `"${title}" ` : '';
    throw new TypeError(`${prefix}expected Uint8Array, not Proxy`);
  }
  if (length !== undefined && realLen !== length) {
    const prefix = title ? `"${title}" ` : '';
    throw new RangeError(`${prefix}expected Uint8Array of length ${length}, got ${realLen}`);
  }
  if (value.length !== realLen) {
    const prefix = title ? `"${title}" ` : '';
    throw new RangeError(`${prefix}Uint8Array length mismatch`);
  }
  return value as Uint8Array<ArrayBuffer>;
}

/** Asserts that a value is a boolean. */
export function abool(value: boolean, title: string = ''): boolean {
  if (typeof value !== 'boolean') {
    const prefix = title ? `"${title}" ` : '';
    throw new TypeError(`${prefix}expected boolean, got type=${typeof value}`);
  }
  return value;
}

/** Cryptographically secure random bytes via `globalThis.crypto.getRandomValues`. */
export function randomBytes(bytesLength: number = 32): Uint8Array<ArrayBuffer> {
  anumber(bytesLength, 'bytesLength');
  const cr = (globalThis as any).crypto;
  if (typeof cr?.getRandomValues !== 'function')
    throw new Error('crypto.getRandomValues must be defined');
  return cr.getRandomValues(new Uint8Array(bytesLength)) as Uint8Array<ArrayBuffer>;
}

const HEXES: string[] = /* @__PURE__ */ (() =>
  Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0')))();

export function bytesToHex(bytes: Uint8Array): string {
  abytes(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) hex += HEXES[bytes[i]];
  return hex;
}

const asciiToBase16 = (ch: number): number => {
  if (ch >= 48 && ch <= 57) return ch - 48;
  if (ch >= 65 && ch <= 70) return ch - 55;
  if (ch >= 97 && ch <= 102) return ch - 87;
  return -1;
};

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  if (typeof hex !== 'string') throw new TypeError('hex string expected, got ' + typeof hex);
  const hl = hex.length;
  const al = hl / 2;
  if (hl % 2) throw new Error('hex string expected, got unpadded hex of length ' + hl);
  const array = new Uint8Array(al);
  for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
    const n1 = asciiToBase16(hex.charCodeAt(hi));
    const n2 = asciiToBase16(hex.charCodeAt(hi + 1));
    if (n1 < 0 || n2 < 0)
      throw new Error('hex string expected, got non-hex character "' + hex[hi] + hex[hi + 1] + '"');
    array[ai] = (n1 << 4) | n2;
  }
  return array;
}

export function aarray<T>(
  item: unknown,
  title: string,
  inner: (elm: T, title: string) => void = () => {}
): T[] {
  if (!Array.isArray(item))
    throw new TypeError(`"${title}" expected array, got type=${typeof item}`);
  for (let i = 0; i < item.length; i++) inner(item[i], `${title}[${i}]`);
  return item;
}

export function aobject<T extends object>(value: unknown, title: string = 'object'): T {
  if (
    value === null ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.prototype.toString.call(value) !== '[object Object]'
  )
    throw new TypeError(
      title === 'object'
        ? 'expected valid options object'
        : `"${title}" expected object, got type=${typeof value}`
    );
  return value as T;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function copyBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(abytes(bytes));
}

export function byteSwap64<T extends ArrayBufferView>(arr: T): T {
  const bytes = new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength);
  for (let i = 0; i < bytes.length; i += 8) {
    const a0 = bytes[i + 0];
    const a1 = bytes[i + 1];
    const a2 = bytes[i + 2];
    const a3 = bytes[i + 3];
    bytes[i + 0] = bytes[i + 7];
    bytes[i + 1] = bytes[i + 6];
    bytes[i + 2] = bytes[i + 5];
    bytes[i + 3] = bytes[i + 4];
    bytes[i + 4] = a3;
    bytes[i + 5] = a2;
    bytes[i + 6] = a1;
    bytes[i + 7] = a0;
  }
  return arr;
}

export const baswap64If: <T extends ArrayBufferView>(arr: T) => T = isLE
  ? (arr) => arr
  : byteSwap64;

/** Shared key-generation surface for signers and KEMs. */
export type CryptoKeys = {
  /** Optional metadata about the algorithm family or variant. */
  info?: { type?: string };
  /** Public byte lengths for the exported key material. */
  lengths: { seed?: number; publicKey?: number; secretKey?: number };
  /**
   * Generate one secret/public keypair.
   * @param seed - Optional seed bytes for deterministic key generation.
   * @returns Fresh secret/public keypair.
   */
  keygen: (seed?: Uint8Array) => {
    secretKey: Uint8Array<ArrayBuffer>;
    publicKey: Uint8Array<ArrayBuffer>;
  };
  /**
   * Derive one public key from a secret key.
   * @param secretKey - Secret key bytes.
   * @returns Public key bytes.
   */
  getPublicKey: (secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
};

/** Verification options shared by the signature APIs. */
export type VerOpts = {
  /** Optional application-defined context string. */
  context?: Uint8Array;
};

/** Signing options shared by the signature APIs. */
export type SigOpts = VerOpts & {
  /** Optional extra entropy or `false` to disable randomized signing. */
  extraEntropy?: Uint8Array | false;
};

export function validateOpts(opts: object): void {
  if (isBytes(opts)) throw new TypeError('"opts" expected object, got Uint8Array');
  if (ArrayBuffer.isView(opts)) throw new TypeError('"opts" expected object, got ArrayBuffer view');
  aobject(opts, 'opts');
}

const hasOwn = (o: object, k: PropertyKey) => Object.prototype.hasOwnProperty.call(o, k);
function getOwnOption(opts: object, key: string): unknown {
  if (hasOwn(opts, key)) return (opts as any)[key];
  if (!(key in opts)) return undefined;
  for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn(p, key)) continue;
    if (p === Object.prototype) return undefined;
    throw new TypeError(`"${key}" option must be an own property`);
  }
  return undefined;
}

export const VER_OPT_KEYS: readonly ['context'] = /* @__PURE__ */ Object.freeze([
  'context',
] as const);
export const SIG_OPT_KEYS: readonly ['context', 'extraEntropy'] = /* @__PURE__ */ Object.freeze([
  'context',
  'extraEntropy',
] as const);

export function checkOptKeys<T extends object>(opts: T, allowed: readonly string[]): T {
  validateOpts(opts);
  for (const k of Object.keys(opts)) {
    if (allowed.includes(k)) continue;
    if ((opts as Record<string, unknown>)[k] === undefined) continue;
    throw new TypeError(
      'unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(', ')
    );
  }
  const normalized = Object.create(null) as Record<string, unknown>;
  for (const k of allowed) {
    const v = getOwnOption(opts, k);
    if (v !== undefined) normalized[k] = v;
  }
  return Object.freeze(normalized) as T;
}

export function validateVerOpts<T extends VerOpts>(
  opts: T,
  allowed: readonly string[] = VER_OPT_KEYS
): T {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== undefined) abytes(normalized.context, undefined, 'opts.context');
  return normalized;
}

export function validateSigOpts<T extends SigOpts>(
  opts: T,
  allowed: readonly string[] = SIG_OPT_KEYS
): T {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== undefined) abytes(normalized.context, undefined, 'opts.context');
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== undefined)
    abytes(normalized.extraEntropy, undefined, 'opts.extraEntropy');
  return normalized;
}

/** Generic signature interface with key generation, signing, and verification. */
export type Signer = CryptoKeys & {
  /** Public byte lengths for signatures and signing randomness. */
  lengths: { signRand?: number; signature?: number };
  /**
   * Sign one message.
   * @param msg - Message bytes to sign.
   * @param secretKey - Secret key bytes.
   * @param opts - Optional signing options.
   * @returns Signature bytes.
   */
  sign: (msg: Uint8Array, secretKey: Uint8Array, opts?: SigOpts) => Uint8Array<ArrayBuffer>;
  /**
   * Verify one signature.
   * @param sig - Signature bytes.
   * @param msg - Signed message bytes.
   * @param publicKey - Public key bytes.
   * @param opts - Optional verification options.
   * @returns `true` when the signature is valid, `false` otherwise.
   */
  verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts?: VerOpts) => boolean;
};

/** Generic key encapsulation mechanism interface. */
export type KEM = CryptoKeys & {
  /** Public byte lengths for ciphertexts and optional message randomness. */
  lengths: { cipherText?: number; msg?: number; msgRand?: number };
  /**
   * Encapsulate one shared secret to a recipient public key.
   * @param publicKey - Recipient public key bytes.
   * @param msg - Optional caller-provided randomness/message seed.
   * @returns Ciphertext plus shared secret.
   */
  encapsulate: (
    publicKey: Uint8Array,
    msg?: Uint8Array
  ) => {
    cipherText: Uint8Array<ArrayBuffer>;
    sharedSecret: Uint8Array<ArrayBuffer>;
  };
  /**
   * Recover the shared secret from a ciphertext and recipient secret key.
   * @param cipherText - Ciphertext bytes.
   * @param secretKey - Recipient secret key bytes.
   * @returns Decapsulated shared secret.
   */
  decapsulate: (cipherText: Uint8Array, secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
};

/** Bidirectional encoder/decoder interface. */
export interface Coder<F, T> {
  encode(from: F): T;
  decode(to: T): F;
}

/** Encoder/decoder interface specialized for byte arrays. */
export interface BytesCoder<T> extends Coder<T, Uint8Array> {
  encode: (data: T) => Uint8Array<ArrayBuffer>;
  decode: (bytes: Uint8Array) => T;
}

/** Fixed-length byte encoder/decoder. */
export type BytesCoderLen<T> = BytesCoder<T> & { bytesLen: number };

type UnCoder<T> = T extends BytesCoder<infer U> ? U : never;
type SplitOut<T extends (number | BytesCoderLen<any>)[]> = {
  [K in keyof T]: T[K] extends number ? Uint8Array : UnCoder<T[K]>;
};

export function splitCoder<T extends (number | BytesCoderLen<any>)[]>(
  label: string,
  ...lengths: T
): BytesCoder<SplitOut<T>> & { bytesLen: number } {
  const getLength = (c: number | BytesCoderLen<any>) =>
    typeof c === 'number' ? c : (c as BytesCoderLen<any>).bytesLen;
  for (let i = 0; i < lengths.length; i++) anumber(getLength(lengths[i]), `lengths[${i}]`);
  const bytesLen: number = lengths.reduce((sum: number, a) => sum + getLength(a), 0);
  return {
    bytesLen,
    encode: (bufs: T) => {
      const res = new Uint8Array(bytesLen);
      for (let i = 0, pos = 0; i < lengths.length; i++) {
        const c = lengths[i];
        const l = getLength(c);
        const b: Uint8Array = typeof c === 'number' ? (bufs[i] as any) : c.encode(bufs[i]);
        abytes(b, l, label);
        res.set(b, pos);
        if (typeof c !== 'number') b.fill(0);
        pos += l;
      }
      return res;
    },
    decode: (buf: Uint8Array) => {
      abytes(buf, bytesLen, label);
      const res: any[] = [];
      try {
        for (const c of lengths) {
          const l = getLength(c);
          const b = buf.subarray(0, l);
          res.push(typeof c === 'number' ? b : c.decode(b));
          buf = buf.subarray(l);
        }
        return res as SplitOut<T>;
      } catch (e) {
        for (let i = 0; i < res.length; i++) {
          if (typeof lengths[i] !== 'number' && ArrayBuffer.isView(res[i])) {
            new Uint8Array(res[i].buffer, res[i].byteOffset, res[i].byteLength).fill(0);
          }
        }
        throw e;
      }
    },
  } as any;
}

export function cleanBytes(...list: (TypedArray | TypedArray[])[]): void {
  for (const t of list) {
    if (Array.isArray(t)) for (const b of t) b.fill(0);
    else t.fill(0);
  }
}

export function getMask(bits: number): number {
  anumber(bits, 'bits');
  if (bits > 32) throw new RangeError('"bits" expected <= 32, got ' + bits);
  return bits === 32 ? 0xffffffff : ~(-1 << bits) >>> 0;
}

export const EMPTY: Uint8Array<ArrayBuffer> = /* @__PURE__ */ Uint8Array.of();

export function getMessage(msg: Uint8Array, ctx: Uint8Array = EMPTY): Uint8Array<ArrayBuffer> {
  abytes(msg, undefined, 'msg');
  abytes(ctx, undefined, 'ctx');
  if (ctx.length > 255) throw new RangeError('context should be 255 bytes or less');
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg) as Uint8Array<ArrayBuffer>;
}

const oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2]);
const XOF_OID_OUTPUT_LEN: Record<string, number> = /* @__PURE__ */ (() => ({
  '060960864801650304020b': 32,
  '060960864801650304020c': 64,
}))();

export function checkHash(hash: CHash, requiredStrength: number = 0): void {
  if (typeof hash !== 'function' || typeof (hash as any).create !== 'function')
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  anumber(hash.outputLen, 'hash.outputLen');
  anumber(hash.blockLen, 'hash.blockLen');
  anumber(requiredStrength, 'requiredStrength');
  const oid = hash.oid as unknown as Uint8Array;
  abytes(oid, undefined, 'hash.oid');
  if (!equalBytes(oid.subarray(0, 10), oidNistP))
    throw new Error('"hash.oid" is invalid: expected NIST hash');
  const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid as Uint8Array)];
  if (xofLen !== undefined && hash.outputLen !== xofLen) {
    throw new Error(
      'Pre-hash XOF output length must be ' + xofLen + ' bytes for this OID, got: ' + hash.outputLen
    );
  }
  const collisionResistance = (hash.outputLen * 8) / 2;
  if (requiredStrength > collisionResistance) {
    throw new Error(
      'Pre-hash security strength too low: ' +
        collisionResistance +
        ', required: ' +
        requiredStrength
    );
  }
}

export function getMessagePrehash(
  hash: CHash,
  msg: Uint8Array,
  ctx: Uint8Array = EMPTY
): Uint8Array<ArrayBuffer> {
  checkHash(hash);
  abytes(msg, undefined, 'msg');
  abytes(ctx, undefined, 'ctx');
  if (ctx.length > 255) throw new RangeError('context should be 255 bytes or less');
  const { outputLen, oid } = hash;
  const hashed = abytes(hash(msg) as Uint8Array<ArrayBuffer>, outputLen, 'hash(msg)');
  return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid!, hashed) as Uint8Array<ArrayBuffer>;
}
