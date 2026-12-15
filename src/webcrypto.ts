/**
 * Small wrappers over native WebCrypto.
 * @module
 */
import {
  mkCipherAsync,
  type Cipher,
  type CipherDef,
  type CipherFactory,
} from './ciphers-abstract.ts';
import { cbc as def_cbc, ctr as def_ctr, gcm as def_gcm } from './ciphers.ts';
import {
  mkHashAsync,
  type HashDef,
  type HashInstance,
  type HashState,
  type HashStream,
  type HashStreamInput,
  type HashStreamOpts,
  type OutputOpts,
  type HashBatchOpts,
} from './hashes-abstract.ts';
import {
  sha1 as def_sha1,
  sha224 as def_sha224,
  sha256 as def_sha256,
  sha384 as def_sha384,
  sha3_256 as def_sha3_256,
  sha3_384 as def_sha3_384,
  sha3_512 as def_sha3_512,
  sha512 as def_sha512,
} from './hashes.ts';
import type { Pbkdf2Opts } from './kdf.ts';
import {
  abytes,
  ahash,
  anumber,
  checkOpts,
  clean,
  copyBytes,
  kdfInputToBytes,
  type Asyncify,
  type KDFInput,
} from './utils.ts';
export type {
  OutputOpts,
  HashBatchOpts,
  HashStreamInput,
  HashStreamOpts,
  HashState,
  HashStream,
  HashDef,
  Asyncify,
  Cipher,
  CipherDef,
};

type WebHash<Opts = any> = HashInstance<Opts> & {
  isSupported: () => Promise<boolean>;
  webCryptoName: string;
};
type WebCipher = CipherFactory & { isSupported: () => Promise<boolean> };

const subtleMaybe = () => {
  const cr = typeof globalThis === 'object' ? (globalThis as any).crypto : undefined;
  return typeof cr?.subtle === 'object' && cr.subtle ? cr.subtle : undefined;
};
const subtle = () => {
  const sb = subtleMaybe();
  if (sb) return sb;
  throw new Error('crypto.subtle must be defined');
};

// Cache WebCrypto support probes per process; runtime crypto availability is treated as stable.
const probeCache = new Map<string, Promise<boolean>>();
const probe = (name: string, fn: () => Promise<boolean>) => {
  let p = probeCache.get(name);
  if (!p) {
    // isSupported() is a boolean gate, so backend probe failures are treated as unsupported.
    p = fn().catch(() => false);
    probeCache.set(name, p);
  }
  return p;
};
const probeDigest = (name: string) =>
  probe(`digest:${name}`, async () => {
    const sb = subtleMaybe();
    if (!sb) return false;
    // One byte is valid for supported SHA digests; this checks availability, not known-answer output.
    const data = new Uint8Array(1);
    try {
      await sb.digest(name, data);
      return true;
    } finally {
      clean(data);
    }
  });

const mode = {
  CBC: 'AES-CBC',
  CTR: 'AES-CTR',
  GCM: 'AES-GCM',
} as const;
type BlockMode = (typeof mode)[keyof typeof mode];
const getCryptParams = (algo: BlockMode, nonce: Uint8Array, aad?: Uint8Array) => {
  if (algo === mode.CBC) return { name: algo, iv: nonce };
  // Use the full AES counter block so WebCrypto CTR matches the sync ctr() wrapper on low-64 carry.
  if (algo === mode.CTR) return { name: mode.CTR, counter: nonce, length: 128 };
  if (algo === mode.GCM) {
    // Set every dictionary member as an own property: some backends (e.g. Node v22/v24) copy params
    // into a plain object, so the null-prototype snapshot in crypt() alone does not stop a polluted
    // Object.prototype.tagLength / additionalData from leaking in. 128-bit tags are the spec
    // default; empty AAD is identical to absent AAD in GCM.
    return { name: algo, iv: nonce, additionalData: aad || new Uint8Array(0), tagLength: 128 };
  }
  throw new Error('unknown block mode');
};
const getKeyParams = (algo: BlockMode, key: Uint8Array) =>
  algo.startsWith('AES-') ? { name: algo, length: key.length * 8 } : { name: algo };
const probeCipher = (algo: BlockMode, keyLens: number[], nonceLen: number) =>
  probe(`cipher:${algo}`, async () => {
    const sb = subtleMaybe();
    if (!sb) return false;
    const nonce = new Uint8Array(nonceLen);
    const data = new Uint8Array(32);
    try {
      const params = getCryptParams(algo, nonce);
      for (const keyLen of keyLens) {
        const key = new Uint8Array(keyLen);
        try {
          const iKey = await sb.importKey(
            'raw',
            key as BufferSource,
            getKeyParams(algo, key),
            false,
            ['encrypt', 'decrypt']
          );
          const enc = await sb.encrypt(params, iKey, data as BufferSource);
          await sb.decrypt(params, iKey, enc);
          return true;
        } catch {
        } finally {
          clean(key);
        }
      }
      return false;
    } finally {
      clean(nonce, data);
    }
  });

const ZERO = /* @__PURE__ */ Uint8Array.of();
const webHashNames = new WeakMap<object, string>();
const webHashNamesByDef = new Map<object, string>([
  [def_sha1 as object, 'SHA-1'],
  [def_sha224 as object, 'SHA-224'],
  [def_sha256 as object, 'SHA-256'],
  [def_sha384 as object, 'SHA-384'],
  [def_sha512 as object, 'SHA-512'],
  [def_sha3_256 as object, 'SHA3-256'],
  [def_sha3_384 as object, 'SHA3-384'],
  [def_sha3_512 as object, 'SHA3-512'],
]);
const getWebHashName = (hash: HashInstance<any>) => {
  ahash(hash);
  if (Object.hasOwn(hash, 'webCryptoName') && typeof (hash as any).webCryptoName === 'string')
    return (hash as any).webCryptoName;
  const name = webHashNames.get(hash as object);
  if (name) return name;
  if (!Object.hasOwn(hash, 'getPlatform') || hash.getPlatform() !== 'webcrypto')
    throw new Error('non-web hash');
  const byDef = webHashNamesByDef.get(hash.getDefinition() as object);
  if (byDef) return byDef;
  throw new Error('non-web hash');
};

const createWebHash = (name: string, def: any): WebHash => {
  const supported = () => probeDigest(name);
  const hash = mkHashAsync(
    def,
    {
      hash: async (msg: Uint8Array) => {
        abytes(msg);
        return new Uint8Array(await subtle().digest(name, msg as BufferSource));
      },
    },
    'webcrypto',
    supported,
    { webCryptoName: name }
  ) as WebHash;
  // HMAC/HKDF/PBKDF2 and shared tests read the public descriptor metadata directly, so the wrapper
  // must expose the same immutable surface as noble-hashes instead of hiding the digest name in maps.
  webHashNames.set(hash as object, name);
  return hash;
};

/**
 * WebCrypto SHA1 legacy hash function from RFC 3174.
 * @param msg - message to hash.
 * @param opts - optional {@link OutputOpts} hash output configuration.
 * @returns Hash output bytes.
 * @example
 * ```ts
 * import { sha1 } from '@awasm/noble/webcrypto.js';
 * if (await sha1.isSupported()) await sha1.async(new Uint8Array([1, 2, 3]));
 * ```
 */
export const sha1: WebHash = /* @__PURE__ */ createWebHash('SHA-1', def_sha1);
/**
 * WebCrypto SHA2-224 hash function from RFC 6234.
 * @param msg - message to hash.
 * @param opts - optional {@link OutputOpts} hash output configuration.
 * @returns Hash output bytes.
 * @example
 * ```ts
 * import { sha224 } from '@awasm/noble/webcrypto.js';
 * if (await sha224.isSupported()) await sha224.async(new Uint8Array([1, 2, 3]));
 * ```
 */
export const sha224: WebHash = /* @__PURE__ */ createWebHash('SHA-224', def_sha224);
/**
 * WebCrypto SHA2-256 hash function from RFC 4634.
 * @param msg - message to hash.
 * @param opts - optional {@link OutputOpts} hash output configuration.
 * @returns Hash output bytes.
 * @example
 * ```ts
 * import { sha256 } from '@awasm/noble/webcrypto.js';
 * if (await sha256.isSupported()) await sha256.async(new Uint8Array([1, 2, 3]));
 * ```
 */
export const sha256: WebHash = /* @__PURE__ */ createWebHash('SHA-256', def_sha256);
/**
 * WebCrypto SHA2-384 hash function from RFC 4634.
 * @param msg - message to hash.
 * @param opts - optional {@link OutputOpts} hash output configuration.
 * @returns Hash output bytes.
 * @example
 * ```ts
 * import { sha384 } from '@awasm/noble/webcrypto.js';
 * if (await sha384.isSupported()) await sha384.async(new Uint8Array([1, 2, 3]));
 * ```
 */
export const sha384: WebHash = /* @__PURE__ */ createWebHash('SHA-384', def_sha384);
/**
 * WebCrypto SHA2-512 hash function from RFC 4634.
 * @param msg - message to hash.
 * @param opts - optional {@link OutputOpts} hash output configuration.
 * @returns Hash output bytes.
 * @example
 * ```ts
 * import { sha512 } from '@awasm/noble/webcrypto.js';
 * if (await sha512.isSupported()) await sha512.async(new Uint8Array([1, 2, 3]));
 * ```
 */
export const sha512: WebHash = /* @__PURE__ */ createWebHash('SHA-512', def_sha512);
/**
 * WebCrypto SHA3-256 hash function.
 * @param msg - message to hash.
 * @param opts - optional {@link OutputOpts} hash output configuration.
 * @returns Hash output bytes.
 * @example
 * ```ts
 * import { sha3_256 } from '@awasm/noble/webcrypto.js';
 * if (await sha3_256.isSupported()) await sha3_256.async(new Uint8Array([1, 2, 3]));
 * ```
 */
export const sha3_256: WebHash = /* @__PURE__ */ createWebHash('SHA3-256', def_sha3_256);
/**
 * WebCrypto SHA3-384 hash function.
 * @param msg - message to hash.
 * @param opts - optional {@link OutputOpts} hash output configuration.
 * @returns Hash output bytes.
 * @example
 * ```ts
 * import { sha3_384 } from '@awasm/noble/webcrypto.js';
 * if (await sha3_384.isSupported()) await sha3_384.async(new Uint8Array([1, 2, 3]));
 * ```
 */
export const sha3_384: WebHash = /* @__PURE__ */ createWebHash('SHA3-384', def_sha3_384);
/**
 * WebCrypto SHA3-512 hash function.
 * @param msg - message to hash.
 * @param opts - optional {@link OutputOpts} hash output configuration.
 * @returns Hash output bytes.
 * @example
 * ```ts
 * import { sha3_512 } from '@awasm/noble/webcrypto.js';
 * if (await sha3_512.isSupported()) await sha3_512.async(new Uint8Array([1, 2, 3]));
 * ```
 */
export const sha3_512: WebHash = /* @__PURE__ */ createWebHash('SHA3-512', def_sha3_512);

/**
 * WebCrypto HMAC message authentication code from RFC 2104.
 * @param hash - hash function definition.
 * @param key - secret MAC key bytes.
 * @param message - message to authenticate.
 * @returns Authentication tag bytes.
 * @example
 * ```ts
 * import { hmac, sha256 } from '@awasm/noble/webcrypto.js';
 * if (await sha256.isSupported())
 *   await hmac(sha256, new Uint8Array([1, 2, 3]), new Uint8Array([4, 5, 6]));
 * ```
 */
export const hmac: {
  (hash: HashInstance<any>, key: Uint8Array, message: Uint8Array): Promise<Uint8Array>;
  create(hash: HashInstance<any>, key: Uint8Array): never;
} = /* @__PURE__ */ (() => {
  const fn = (async (
    hash: HashInstance<any>,
    key: Uint8Array,
    message: Uint8Array
  ): Promise<Uint8Array> => {
    const webHash = getWebHashName(hash);
    abytes(key, undefined, 'key');
    abytes(message, undefined, 'message');
    const backend = subtle();
    const copy = copyBytes(message);
    try {
      const wkey = await backend.importKey(
        'raw',
        key as BufferSource,
        // Explicit own `length`: Node 22 normalizes params into a plain object and would
        // otherwise read an inherited (possibly polluted) Object.prototype.length.
        // Empty keys are rejected by WebCrypto anyway, so only set it for non-empty keys.
        {
          __proto__: null,
          name: 'HMAC',
          hash: webHash,
          ...(key.length ? { length: key.length * 8 } : {}),
        } as HmacImportParams,
        false,
        ['sign']
      );
      return new Uint8Array(await backend.sign('HMAC', wkey, copy));
    } finally {
      clean(copy);
    }
  }) as typeof hmac;
  fn.create = (_hash: HashInstance<any>, _key: Uint8Array) => {
    throw new Error('streaming is not supported');
  };
  return fn;
})();

/**
 * WebCrypto HKDF extract-and-expand key derivation from RFC 5869.
 * @param hash - hash function definition.
 * @param ikm - input keying material.
 * @param salt - optional salt bytes.
 * @param info - optional context bytes.
 * @param length - requested output length in bytes.
 * @throws If WebCrypto is unavailable or the requested algorithm is unsupported. {@link Error}
 * @returns Derived output bytes.
 * @example
 * ```ts
 * import { hkdf, sha256 } from '@awasm/noble/webcrypto.js';
 * if (await sha256.isSupported())
 *   await hkdf(sha256, new Uint8Array([1, 2, 3]), new Uint8Array([4, 5, 6]), new Uint8Array([7]), 16);
 * ```
 */
export const hkdf = async (
  hash: HashInstance<any>,
  ikm: Uint8Array,
  salt: Uint8Array | undefined,
  info: Uint8Array | undefined,
  length: number
): Promise<Uint8Array> => {
  const webHash = getWebHashName(hash);
  abytes(ikm, undefined, 'ikm');
  anumber(length, 'length');
  if (length > 255 * hash.outputLen) throw new Error('Length must be <= 255*HashLen');
  if (salt !== undefined) abytes(salt, undefined, 'salt');
  if (info !== undefined) abytes(info, undefined, 'info');
  const backend = subtle();
  const copies = [copyBytes(salt || ZERO), copyBytes(info || ZERO)];
  try {
    const key = await backend.importKey('raw', ikm as BufferSource, 'HKDF', false, ['deriveBits']);
    const params = { name: 'HKDF', hash: webHash, salt: copies[0], info: copies[1] };
    const out = new Uint8Array(await backend.deriveBits(params, key, 8 * length));
    if (out.length !== length) {
      clean(out);
      throw new Error('WebCrypto returned an invalid derived key length');
    }
    return out as Uint8Array;
  } finally {
    clean(...copies);
  }
};

const pbkdf2Async = async (
  hash: HashInstance<any>,
  password: KDFInput,
  salt: KDFInput,
  opts: Pbkdf2Opts
) => {
  const webHash = getWebHashName(hash);
  const _opts = checkOpts({ dkLen: 32 }, opts);
  const { c, dkLen } = _opts;
  anumber(c, 'c');
  anumber(dkLen, 'dkLen');
  // Native PBKDF2 bindings may abort on iteration counts beyond their signed 32-bit limit.
  if (c > 0x7fffffff) throw new Error('"c" exceeds WebCrypto backend limit');
  // RFC 8018 §5.2 defines dkLen as a positive integer.
  if (dkLen < 1) throw new Error('"dkLen" must be >= 1');
  // deriveBits takes an unsigned 32-bit bit count; larger byte lengths wrap to zero.
  if (dkLen >= 2 ** 29) throw new Error('derived key too long');
  const backend = subtle();
  const _password = kdfInputToBytes(password, 'password');
  try {
    const bytes = kdfInputToBytes(salt, 'salt');
    const _salt = typeof salt === 'string' ? bytes : copyBytes(bytes);
    try {
      const key = await backend.importKey('raw', _password as BufferSource, 'PBKDF2', false, [
        'deriveBits',
      ]);
      const params = { name: 'PBKDF2', salt: _salt, iterations: c, hash: webHash };
      const out = new Uint8Array(await backend.deriveBits(params, key, 8 * dkLen));
      if (out.length !== dkLen) {
        clean(out);
        throw new Error('WebCrypto returned an invalid derived key length');
      }
      return out as Uint8Array;
    } finally {
      clean(_salt);
    }
  } finally {
    if (typeof password === 'string') clean(_password);
  }
};
type WebPbkdf2 = (hash: HashInstance<any>) => {
  (password: KDFInput, salt: KDFInput, opts: Pbkdf2Opts): never;
  async: (password: KDFInput, salt: KDFInput, opts: Pbkdf2Opts) => Promise<Uint8Array>;
};
/**
 * WebCrypto PBKDF2-HMAC key-derivation factory from RFC 8018.
 * @param hash - hash function definition.
 * @returns One-shot PBKDF2 helper with async support.
 * @example
 * ```ts
 * import { pbkdf2, sha256 } from '@awasm/noble/webcrypto.js';
 * if (await sha256.isSupported())
 *   await pbkdf2(sha256).async(new Uint8Array([1, 2, 3]), new Uint8Array([4, 5, 6]), { c: 10, dkLen: 16 });
 * ```
 */
export const pbkdf2: WebPbkdf2 = ((hash: HashInstance<any>) => {
  const fn = ((_password: KDFInput, _salt: KDFInput, _opts: Pbkdf2Opts) => {
    throw new Error('sync is not supported');
  }) as ReturnType<WebPbkdf2>;
  fn.async = (password: KDFInput, salt: KDFInput, opts: Pbkdf2Opts) =>
    pbkdf2Async(hash, password, salt, opts);
  return fn;
}) as WebPbkdf2;

const crypt = async (
  direction: 'encrypt' | 'decrypt',
  key: Uint8Array,
  keyParams: any,
  cryptParams: any,
  data: Uint8Array
): Promise<Uint8Array> => {
  const backend = subtle();
  // WebCrypto reads optional dictionary fields through the prototype chain.
  const params = { __proto__: null, ...cryptParams };
  const copies = [copyBytes(key)];
  try {
    // Key import yields; snapshot operation parameters before callers can mutate them.
    for (const name of ['iv', 'counter', 'additionalData']) {
      if (params[name] === undefined) continue;
      params[name] = copyBytes(params[name]);
      copies.push(params[name]);
    }
    const imported = await backend.importKey('raw', copies[0], keyParams, true, [direction]);
    return new Uint8Array(await backend[direction](params, imported, data));
  } finally {
    clean(...copies);
  }
};
/** Internal WebCrypto AES hooks; properties stay mutable so runtimes can replace encrypt/decrypt. */
export const utils = {
  encrypt: (
    key: Uint8Array,
    keyParams: any,
    cryptParams: any,
    plaintext: Uint8Array
  ): Promise<Uint8Array> => crypt('encrypt', key, keyParams, cryptParams, plaintext),
  decrypt: (
    key: Uint8Array,
    keyParams: any,
    cryptParams: any,
    ciphertext: Uint8Array
  ): Promise<Uint8Array> => crypt('decrypt', key, keyParams, cryptParams, ciphertext),
};

const gen = (algo: BlockMode, nonceLength: number, def: any): WebCipher =>
  mkCipherAsync(
    def,
    (key: Uint8Array, ...args: unknown[]) => {
      const nonce = args[0] as Uint8Array;
      const aad = args[1] as Uint8Array | undefined;
      abytes(key, undefined, 'key');
      // WebCrypto AES-GCM accepts 12-byte IVs and, in some runtimes, longer non-12-byte IVs.
      // Local validation follows def.varSizeNonce, so shorter sync-GCM IVs may still be rejected by backend.
      abytes(nonce, def.varSizeNonce ? undefined : nonceLength, 'nonce');
      if (aad !== undefined) abytes(aad, undefined, 'aad');
      const keyParams = getKeyParams(algo, key);
      const cryptParams = getCryptParams(algo, nonce, aad);
      let consumed = false;
      return {
        encrypt: async (plaintext: Uint8Array) => {
          abytes(plaintext, undefined, 'plaintext');
          if (consumed) throw new Error('Cannot encrypt() twice with same key / nonce');
          consumed = true;
          return utils.encrypt(key, keyParams, cryptParams, plaintext);
        },
        decrypt: async (ciphertext: Uint8Array) => {
          abytes(ciphertext, undefined, 'ciphertext');
          return utils.decrypt(key, keyParams, cryptParams, ciphertext);
        },
      };
    },
    'webcrypto',
    // Real AES wrappers derive `{length: key.length * 8}` and accept AES-192, so the support
    // probe must try 24-byte keys too instead of treating AES-192-only runtimes as unsupported.
    () => probeCipher(algo, [16, 24, 32], nonceLength)
  ) as WebCipher;

/**
 * WebCrypto AES-CBC cipher from NIST SP 800-38A.
 * Callers must supply an unpredictable 16-byte IV and authenticate ciphertext separately.
 * @param key - secret key bytes.
 * @param args - cipher arguments such as 16-byte IV bytes.
 * @returns Configured cipher instance.
 * @example
 * ```ts
 * import { cbc } from '@awasm/noble/webcrypto.js';
 * if (await cbc.isSupported())
 *   await cbc(new Uint8Array(16), new Uint8Array(16)).encrypt.async(new Uint8Array(16));
 * ```
 */
export const cbc: WebCipher = /* @__PURE__ */ gen(/* @__PURE__ */ (() => mode.CBC)(), 16, def_cbc);
/**
 * WebCrypto AES-CTR mode from NIST SP 800-38A.
 * Callers must supply a unique 16-byte initial counter block per key and authenticate ciphertext separately.
 * @param key - secret key bytes.
 * @param args - cipher arguments such as 16-byte initial counter block bytes.
 * @returns Configured cipher instance.
 * @example
 * ```ts
 * import { ctr } from '@awasm/noble/webcrypto.js';
 * if (await ctr.isSupported())
 *   await ctr(new Uint8Array(16), new Uint8Array(16)).encrypt.async(new Uint8Array(16));
 * ```
 */
export const ctr: WebCipher = /* @__PURE__ */ gen(/* @__PURE__ */ (() => mode.CTR)(), 16, def_ctr);
/**
 * WebCrypto AES-GCM authenticated cipher from NIST SP 800-38D.
 * Returns ciphertext with a 16-byte tag, requires unique IVs per key, and leaves
 * nonce-shape enforcement beyond raw bytes to the backend.
 * @param key - secret key bytes.
 * @param args - cipher arguments such as nonce and AAD bytes.
 * @returns Configured cipher instance.
 * @example
 * ```ts
 * import { gcm } from '@awasm/noble/webcrypto.js';
 * if (await gcm.isSupported())
 *   await gcm(new Uint8Array(16), new Uint8Array(12), new Uint8Array([1, 2, 3])).encrypt.async(new Uint8Array(16));
 * ```
 */
export const gcm: WebCipher = /* @__PURE__ */ gen(/* @__PURE__ */ (() => mode.GCM)(), 12, def_gcm);
