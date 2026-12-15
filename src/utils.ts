/**
 * Utilities: assertions, conversions.
 * @module
 */

/** Whether the current platform is little-endian. */
export const isLE: boolean = /* @__PURE__ */ (() =>
  new Uint8Array(new Uint32Array([0x11223344]).buffer)[0] === 0x44)();

/** Checks if something is Uint8Array. Be careful: nodejs Buffer will return true. */
/**
 * Checks whether a value is a byte-oriented Uint8Array view.
 * @param a - value to inspect.
 * @returns True when the value is a Uint8Array-compatible byte view.
 * @example
 * ```ts
 * import { isBytes } from '@awasm/noble/utils.js';
 * isBytes(new Uint8Array([1, 2, 3]));
 * ```
 */
export function isBytes(a: unknown): a is Uint8Array {
  // Plain `instanceof Uint8Array` is too strict for some Buffer / proxy / cross-realm cases.
  // The fallback still requires a real ArrayBuffer view, so plain
  // JSON-deserialized `{ constructor: ... }` spoofing is rejected, and
  // `BYTES_PER_ELEMENT === 1` keeps the fallback on byte-oriented views.
  return (
    a instanceof Uint8Array ||
    (ArrayBuffer.isView(a) &&
      a.constructor.name === 'Uint8Array' &&
      'BYTES_PER_ELEMENT' in a &&
      a.BYTES_PER_ELEMENT === 1)
  );
}

/**
 * Asserts something is a non-negative safe integer.
 * @param n - value to validate.
 * @param title - optional field name for error messages.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * ```ts
 * import { anumber } from '@awasm/noble/utils.js';
 * anumber(7, 'count');
 * ```
 */
export function anumber(n: number, title: string = ''): void {
  const prefix = title && `"${title}" `;
  if (typeof n !== 'number') throw new TypeError(`${prefix}expected number, got ${typeof n}`);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new RangeError(`${prefix}expected integer >= 0, got ${n}`);
  }
}

/**
 * Asserts something is Uint8Array.
 * @param value - byte array candidate.
 * @param length - optional exact length requirement.
 * @param title - optional field name for error messages.
 * @returns The validated byte array.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * ```ts
 * import { abytes } from '@awasm/noble/utils.js';
 * abytes(new Uint8Array([1, 2, 3]), 3, 'msg');
 * ```
 */
export function abytes(value: Uint8Array, length?: number, title: string = ''): Uint8Array {
  const bytes = isBytes(value);
  const len = value?.length;
  const needsLen = length !== undefined;
  const prefix = title && `"${title}" `;
  if (!bytes) throw new TypeError(prefix + 'expected Uint8Array, got type=' + typeof value);
  if (needsLen && len !== length)
    throw new RangeError(
      prefix + 'expected Uint8Array of length ' + length + ', got length=' + len
    );
  return value as Uint8Array;
}

/** Generic type encompassing 8/16/32-byte arrays - but not 64-byte. */
// prettier-ignore
export type TypedArray = Int8Array | Uint8ClampedArray | Uint8Array |
  Uint16Array | Int16Array | Uint32Array | Int32Array;

/**
 * Casts a typed-array view to bytes over the same memory region.
 * Shared buffer view in native memory order; used for internal state init, not endian-normalized serialization.
 * @param arr - source typed-array view.
 * @returns Byte view over the same buffer region.
 * @example
 * ```ts
 * import { u8 } from '@awasm/noble/utils.js';
 * u8(new Uint32Array([1]));
 * ```
 */
export function u8(arr: TypedArray): Uint8Array {
  return new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength);
}

/**
 * Casts a typed-array view to 32-bit words over the same memory region.
 * Shared native-order word view; byteOffset must be 4-byte aligned and trailing 1..3 bytes are ignored.
 * @param arr - source typed-array view.
 * @returns Uint32Array view over the same buffer region.
 * @example
 * ```ts
 * import { u32 } from '@awasm/noble/utils.js';
 * u32(new Uint8Array([1, 2, 3, 4]));
 * ```
 */
export function u32(arr: TypedArray): Uint32Array {
  return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}

/**
 * Zeroize typed arrays in place. Warning: JS provides no guarantees.
 * @param arrays - arrays to overwrite with zeros.
 * @example
 * ```ts
 * import { clean } from '@awasm/noble/utils.js';
 * const buf = new Uint8Array([1, 2, 3]);
 * clean(buf);
 * ```
 */
export function clean(...arrays: TypedArray[]): void {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}

/**
 * Create a DataView over the same buffer region; writes through it mutate the original array.
 * @param arr - source typed-array view.
 * @returns DataView over the same buffer region.
 * @example
 * ```ts
 * import { createView } from '@awasm/noble/utils.js';
 * createView(new Uint8Array(8));
 * ```
 */
export function createView(arr: TypedArray): DataView {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}

/**
 * Checks if two byte arrays overlap in the same underlying buffer.
 * This is invalid and can corrupt data.
 * @param a - first byte view.
 * @param b - second byte view.
 * @returns True when the byte ranges overlap.
 * @example
 * ```ts
 * import { overlapBytes } from '@awasm/noble/utils.js';
 * const buf = new Uint8Array(8);
 * overlapBytes(buf.subarray(0, 4), buf.subarray(2, 6));
 * ```
 */
export function overlapBytes(a: Uint8Array, b: Uint8Array): boolean {
  // Zero-length views cannot overwrite anything, even if their offset sits inside another range.
  if (!a.byteLength || !b.byteLength) return false;
  return (
    a.buffer === b.buffer &&
    a.byteOffset < b.byteOffset + b.byteLength &&
    b.byteOffset < a.byteOffset + a.byteLength
  );
}

// Global symbols, but ts doesn't see them: https://github.com/microsoft/TypeScript/issues/31535
declare const TextEncoder: any;

/**
 * Converts string to bytes using UTF8 encoding.
 * Built-in doesn't validate input to be string: we do the check.
 * Non-ASCII details are delegated to the platform TextEncoder.
 * @param str - string to encode.
 * @returns UTF-8 bytes.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * ```ts
 * import { utf8ToBytes } from '@awasm/noble/utils.js';
 * utf8ToBytes('abc');
 * ```
 */
export function utf8ToBytes(str: string): Uint8Array {
  if (typeof str !== 'string') throw new TypeError('string expected');
  const encoded = new TextEncoder().encode(str);
  try {
    return new Uint8Array(encoded); // https://bugzil.la/1681809
  } finally {
    clean(encoded);
  }
}

/** KDFs can accept string or Uint8Array for user convenience. */
export type KDFInput = string | Uint8Array;

/**
 * Copies several Uint8Arrays into one.
 * @param arrays - arrays to concatenate.
 * @returns Concatenated bytes.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * ```ts
 * import { concatBytes } from '@awasm/noble/utils.js';
 * concatBytes(new Uint8Array([1]), new Uint8Array([2, 3]));
 * ```
 */
export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res as Uint8Array;
}

/** Async execution options shared by generator-backed wrappers. */
export type AsyncOpts = {
  /** Total number of progress units for the run. */
  total: number;
  /** Maximum time in ms before yielding control in async mode. */
  asyncTick?: number;
  /**
   * Optional progress callback receiving values in the `[0, 1]` range.
   * Every mkAsync entrypoint in this module instance rejects until this callback returns.
   * @param progress - normalized progress value in the `[0, 1]` range.
   */
  onProgress?: (progress: number) => void;
  /** Optional serialized-state size in bytes for resumable async work. */
  stateBytes?: number;
  /**
   * Save callback for resumable async work.
   * @param state - serialized algorithm state bytes.
   */
  save?: (state: Uint8Array) => void;
  /**
   * Restore callback for resumable async work.
   * @param state - serialized algorithm state bytes.
   */
  restore?: (state: Uint8Array) => void;
  /** Optional scheduler override used instead of the default microtask tick. */
  nextTick?: () => Promise<void>;
};

/** Common async-call options for APIs that expose `.async(...)`. */
export type AsyncRunOpts = Pick<AsyncOpts, 'asyncTick' | 'onProgress' | 'nextTick'>;

/** Function with a matching `.async(...)` variant. */
export type AsyncFn<T extends any[], R> = ((...args: T) => R) & {
  async: (...args: T) => Promise<R>;
};
/** Converts a sync function shape into a sync + async callable shape. */
export type Asyncify<F extends (...args: any[]) => any> = AsyncFn<Parameters<F>, ReturnType<F>>;

/**
 * Cryptographically secure PRNG. Uses internal OS-level `crypto.getRandomValues`.
 * @param bytesLength - number of random bytes to generate.
 * @returns Random bytes.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @throws If a documented runtime validation or state check fails. {@link Error}
 * @example
 * ```ts
 * import { randomBytes } from '@awasm/noble/utils.js';
 * randomBytes(16);
 * ```
 */
export function randomBytes(bytesLength = 32): Uint8Array {
  // Validate upfront so fractional / coercible lengths do not silently
  // truncate through Uint8Array().
  anumber(bytesLength);
  const cr = typeof globalThis === 'object' ? (globalThis as any).crypto : null;
  if (typeof cr?.getRandomValues !== 'function')
    throw new Error('crypto.getRandomValues must be defined');
  return cr.getRandomValues(new Uint8Array(bytesLength));
}

/** Sync cipher: takes byte array and returns byte array. */
export type Cipher = {
  /**
   * Encrypt plaintext bytes.
   * @param plaintext - plaintext bytes to encrypt.
   * @returns Ciphertext bytes.
   */
  encrypt(plaintext: Uint8Array): Uint8Array;
  /**
   * Decrypt ciphertext bytes.
   * @param ciphertext - ciphertext bytes to decrypt.
   * @returns Plaintext bytes.
   */
  decrypt(ciphertext: Uint8Array): Uint8Array;
};

/** Async cipher e.g. from built-in WebCrypto. */
export type AsyncCipher = {
  /**
   * Encrypt plaintext bytes asynchronously.
   * @param plaintext - plaintext bytes to encrypt.
   * @returns Promise resolving to ciphertext bytes.
   */
  encrypt(plaintext: Uint8Array): Promise<Uint8Array>;
  /**
   * Decrypt ciphertext bytes asynchronously.
   * @param ciphertext - ciphertext bytes to decrypt.
   * @returns Promise resolving to plaintext bytes.
   */
  decrypt(ciphertext: Uint8Array): Promise<Uint8Array>;
};

type RemoveNonceInner<T extends any[], Ret> = ((...args: T) => Ret) extends (
  arg0: any,
  arg1: any,
  ...rest: infer R
) => any
  ? (key: Uint8Array, ...args: R) => Ret
  : never;

/** Removes the nonce parameter from a nonce-taking cipher factory type. */
export type RemoveNonce<T extends (...args: any) => any> = RemoveNonceInner<
  Parameters<T>,
  ReturnType<T>
>;
/** Cipher factory shape that accepts `(key, nonce, ...args)`. */
export type CipherWithNonce = ((
  key: Uint8Array,
  nonce: Uint8Array,
  ...args: any[]
) => Cipher | AsyncCipher) & {
  nonceLength?: number;
};

/**
 * Uses CSPRNG for nonce and injects it into ciphertext.
 * For `encrypt`, a `nonceLength`-byte nonce is fetched from CSPRNG and
 * prepended to encrypted ciphertext. For `decrypt`, the first `nonceLength`
 * bytes of ciphertext are treated as nonce.
 *
 * The wrapper always allocates a fresh `nonce || ciphertext` buffer on encrypt
 * and intentionally does not support caller-provided destination buffers.
 * Too-short decrypt inputs are split into short/empty nonce views and then
 * delegated to the wrapped cipher instead of being rejected here first.
 *
 * NOTE: Under the same key, using random nonces (e.g. `managedNonce`) with AES-GCM and ChaCha
 * should be limited to `2**23` (8M) messages to get a collision chance of
 * `2**-50`. Stretching to `2**32` (4B) messages would raise that chance to
 * `2**-33`, still negligible but creeping up.
 * @param fn - nonce-taking cipher factory.
 * @param randomBytes_ - CSPRNG used to generate nonces.
 * @returns Cipher factory that prepends managed nonces to ciphertext.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * ```ts
 * import { managedNonce } from '@awasm/noble/utils.js';
 * import { xchacha20poly1305 } from '@awasm/noble';
 * const cipher = managedNonce(xchacha20poly1305)(new Uint8Array(32));
 * const sealed = cipher.encrypt(new Uint8Array([1, 2, 3]));
 * cipher.decrypt(sealed);
 * ```
 */
export function managedNonce<T extends CipherWithNonce>(
  fn: T,
  randomBytes_: typeof randomBytes = randomBytes
): RemoveNonce<T> {
  if (typeof fn !== 'function')
    throw new TypeError('"fn" expected cipher constructor, got type=' + typeof fn);
  if (typeof randomBytes_ !== 'function')
    throw new TypeError('"randomBytes_" expected function, got type=' + typeof randomBytes_);
  const { nonceLength } = fn;
  const nonceLen = nonceLength as number;
  anumber(nonceLen, 'fn.nonceLength');
  const addNonce = (nonce: Uint8Array, ciphertext: Uint8Array, plaintext: Uint8Array) => {
    const out = concatBytes(nonce, ciphertext);
    // Wrapped ciphers may alias caller plaintext on encrypt(); don't wipe caller-owned bytes here.
    if (!overlapBytes(plaintext, ciphertext)) ciphertext.fill(0);
    return out;
  };
  // NOTE: we cannot support DST here, it would be a mistake:
  // - we don't know how much dst length cipher requires
  // - nonce may unalign dst and break everything
  // - we create new u8a anyway (concatBytes)
  // - previously all args were passed-through to a cipher, but that was a mistake
  const res = ((key: Uint8Array, ...args: any[]): any => ({
    encrypt(plaintext: Uint8Array) {
      abytes(plaintext);
      const nonce = randomBytes_(nonceLen);
      const encrypted = fn(key, nonce, ...args).encrypt(plaintext);
      // @ts-ignore
      if (encrypted instanceof Promise)
        return encrypted.then((ct) => addNonce(nonce, ct, plaintext));
      return addNonce(nonce, encrypted, plaintext);
    },
    decrypt(ciphertext: Uint8Array) {
      abytes(ciphertext);
      const nonce = ciphertext.subarray(0, nonceLen);
      const decrypted = ciphertext.subarray(nonceLen);
      return fn(key, nonce, ...args).decrypt(decrypted);
    },
  })) as RemoveNonce<T> & {
    blockSize?: number;
    nonceLength: number;
    tagLength?: number;
    withAAD?: true;
  };
  // awasm tests and callers still treat managed wrappers as cipher factories, so preserve metadata.
  if ('blockSize' in fn) res.blockSize = (fn as any).blockSize;
  res.nonceLength = nonceLen;
  if ('tagLength' in fn) res.tagLength = (fn as any).tagLength;
  if ((fn as any).withAAD) res.withAAD = true;
  return res as unknown as RemoveNonce<T>;
}
