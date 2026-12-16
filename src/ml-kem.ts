/**
 * ML-KEM: Module Lattice-based Key Encapsulation Mechanism from
 * [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final). A.k.a. CRYSTALS-Kyber.
 * Backed by auditable WASM128 SIMD kernels.
 * @module
 */
import { abytes, copyBytes, equalBytes, type KEM, randomBytes } from './_pq-utils.ts';
import mlKemWasm from './targets/wasm/ml_kem.js';

let _mlKemBusy = false;
function withMlKemWasm<T>(fn: (w: ReturnType<typeof mlKemWasm>) => T): T {
  if (_mlKemBusy) throw new Error('reentrant WASM call');
  _mlKemBusy = true;
  let w: ReturnType<typeof mlKemWasm> | undefined;
  try {
    w = mlKemWasm();
    return fn(w);
  } finally {
    if (w !== undefined) w.wipe();
    _mlKemBusy = false;
  }
}

const N = 256;
const Q = 3329;

/** Public ML-KEM parameter-set description. */
export type KEMParam = {
  /** Polynomial size. */
  N: number;
  /** Module rank. */
  K: number;
  /** Prime modulus. */
  Q: number;
  /** CBD parameter used for secret-key noise. */
  ETA1: number;
  /** CBD parameter used for error noise. */
  ETA2: number;
  /** Compression width for the `u` vector. */
  du: number;
  /** Compression width for the `v` polynomial. */
  dv: number;
  /** Required strength of the randomness source in bits. */
  RBGstrength: number;
};

/** Built-in ML-KEM parameter presets keyed by `512` / `768` / `1024`. */
export const PARAMS: Record<string, KEMParam> = /* @__PURE__ */ (() =>
  Object.freeze({
    512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
    768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
    1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 }),
  } as const))();

/**
 * Prepared (pre-expanded) ML-KEM public key.
 * Caches only public data: packed ek, the expanded matrix Â, decoded t̂ and H(ek).
 */
export type KEMPrepared = {
  /** Detached copy of the source public key. */
  publicKey: Uint8Array<ArrayBuffer>;
  /**
   * Encapsulate one shared secret using the pre-expanded public key.
   * @param msg - Optional 32-byte randomness seed.
   * @returns Ciphertext and 32-byte shared secret.
   */
  encapsulate: (msg?: Uint8Array) => {
    cipherText: Uint8Array<ArrayBuffer>;
    sharedSecret: Uint8Array<ArrayBuffer>;
  };
  /**
   * Decapsulate one ciphertext using the pre-expanded public key and matching secret key.
   * @param cipherText - Ciphertext bytes.
   * @param secretKey - Recipient secret key bytes.
   * @returns 32-byte shared secret.
   */
  decapsulate: (cipherText: Uint8Array, secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
  /** Wipe cached public matrix data. */
  clean: () => void;
};

/** ML-KEM interface with prepared-key support. */
export type MLKEM = KEM & {
  /**
   * Pre-expand a public key for faster repeated encapsulation/decapsulation.
   * @param publicKey - Recipient public key bytes.
   * @returns Prepared key handle.
   */
  prepare: (publicKey: Uint8Array) => KEMPrepared;
};

export type { KEM };

function createKyber(params: KEMParam): MLKEM {
  const { K, ETA1, du, dv } = params;
  const dkPkeLen = 384 * K;
  const pkLen = dkPkeLen + 32;
  const skLen = 2 * dkPkeLen + 96;
  const duBytes = 32 * du;
  const dvBytes = 32 * dv;
  const ctLen = K * duBytes + dvBytes;
  const msgLen = 32;
  const seedLen = 64;
  const aBytes = K * K * 512;
  const tHatOff = 16 * 512;
  const tHatBytes = K * 512;

  const kemLengths = Object.freeze({
    secretKey: skLen,
    publicKey: pkLen,
    cipherText: ctLen,
    seed: seedLen,
    msg: msgLen,
    msgRand: msgLen,
  });

  return Object.freeze({
    info: Object.freeze({ type: 'ml-kem' }),
    lengths: kemLengths,
    keygen: (seed?: Uint8Array) => {
      const ownSeed = seed === undefined;
      const s = ownSeed ? randomBytes(seedLen) : seed;
      try {
        abytes(s, seedLen, 'seed');
        return withMlKemWasm((w) => {
          const seg = w.segments;
          seg.seed.set(s);
          w.keygen(K, ETA1);
          return {
            publicKey: seg.pk.slice(0, pkLen),
            secretKey: seg.sk.slice(0, skLen),
          };
        });
      } finally {
        if (ownSeed) s.fill(0);
      }
    },
    getPublicKey: (secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
      abytes(secretKey, skLen, 'secretKey');
      return Uint8Array.from(secretKey.subarray(dkPkeLen, dkPkeLen + pkLen));
    },
    encapsulate: (publicKey: Uint8Array, msg?: Uint8Array) => {
      const ownMsg = msg === undefined;
      const m = ownMsg ? randomBytes(msgLen) : msg;
      try {
        abytes(publicKey, pkLen, 'publicKey');
        abytes(m, msgLen, 'message');
        return withMlKemWasm((w) => {
          const seg = w.segments;
          seg.pk.set(publicKey);
          seg.msg.set(m);
          if (w.encapsulate(K, ETA1, du, dv)) {
            throw new Error('ML-KEM.encapsulate: wrong publicKey modulus');
          }
          return {
            cipherText: seg.ct.slice(0, ctLen),
            sharedSecret: seg.ss.slice(0, 32),
          };
        });
      } finally {
        if (ownMsg) m.fill(0);
      }
    },
    decapsulate: (cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
      abytes(secretKey, skLen, 'secretKey');
      abytes(cipherText, ctLen, 'cipherText');
      return withMlKemWasm((w) => {
        const seg = w.segments;
        seg.ct.set(cipherText);
        seg.sk.set(secretKey);
        if (w.decapsulate(K, ETA1, du, dv)) {
          throw new Error('invalid secretKey: hash check failed');
        }
        return seg.ss.slice(0, 32);
      });
    },
    prepare: (publicKey: Uint8Array): KEMPrepared => {
      abytes(publicKey, pkLen, 'publicKey');
      const ek = copyBytes(publicKey);
      const { cachedA, cachedTHat, publicKeyHash } = withMlKemWasm((w) => {
        const seg = w.segments;
        seg.pk.set(ek);
        if (w.prepare(K)) throw new Error('ML-KEM.prepare: wrong publicKey modulus');
        return {
          cachedA: seg.polys.slice(0, aBytes),
          cachedTHat: seg.polys.slice(tHatOff, tHatOff + tHatBytes),
          publicKeyHash: seg.pkHash.slice(0, 32),
        };
      });
      let cleaned = false;
      return Object.freeze({
        publicKey: ek,
        encapsulate: (msg?: Uint8Array) => {
          if (cleaned) throw new Error('ML-KEM.encapsulate: prepared key used after clean()');
          const ownMsg = msg === undefined;
          const m = ownMsg ? randomBytes(msgLen) : msg;
          try {
            abytes(m, msgLen, 'message');
            return withMlKemWasm((w) => {
              const seg = w.segments;
              seg.polys.set(cachedA, 0);
              seg.polys.set(cachedTHat, tHatOff);
              seg.pkHash.set(publicKeyHash);
              seg.msg.set(m);
              w.encapsulatePrepared(K, ETA1, du, dv);
              return {
                cipherText: seg.ct.slice(0, ctLen),
                sharedSecret: seg.ss.slice(0, 32),
              };
            });
          } finally {
            if (ownMsg) m.fill(0);
          }
        },
        decapsulate: (cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
          if (cleaned) throw new Error('ML-KEM.decapsulate: prepared key used after clean()');
          abytes(secretKey, skLen, 'secretKey');
          abytes(cipherText, ctLen, 'cipherText');
          return withMlKemWasm((w) => {
            const seg = w.segments;
            seg.ct.set(cipherText);
            seg.sk.set(secretKey);
            const ekEmbedded = seg.sk.subarray(dkPkeLen, dkPkeLen + pkLen);
            const storedHash = seg.sk.subarray(dkPkeLen + pkLen, skLen - 32);
            if (!equalBytes(ekEmbedded, ek) || !equalBytes(storedHash, publicKeyHash))
              throw new Error('ML-KEM.decapsulate: secretKey does not match prepared publicKey');
            seg.polys.set(cachedA, 0);
            seg.polys.set(cachedTHat, tHatOff);
            seg.pkHash.set(publicKeyHash);
            w.decapsulatePrepared(K, ETA1, du, dv);
            return seg.ss.slice(0, 32);
          });
        },
        clean: () => {
          if (!cleaned) {
            cachedA.fill(0);
            cachedTHat.fill(0);
            cleaned = true;
          }
        },
      });
    },
  });
}

/**
 * ML-KEM-512 (FIPS 203): Table 2 row `k=2, η1=3, η2=2, du=10, dv=4`; sizes `800/1632/768/32`.
 * @example
 * Generate ML-KEM-512 keys, encapsulate, and decapsulate.
 * ```ts
 * import { ml_kem512 } from '@awasm/noble/ml-kem.js';
 * const { secretKey, publicKey } = ml_kem512.keygen();
 * const { cipherText, sharedSecret } = ml_kem512.encapsulate(publicKey);
 * const recovered = ml_kem512.decapsulate(cipherText, secretKey);
 * ```
 */
export const ml_kem512: MLKEM = /* @__PURE__ */ (() => createKyber(PARAMS[512]))();

/**
 * ML-KEM-768 (FIPS 203): Table 2 row `k=3, η1=2, η2=2, du=10, dv=4`; sizes `1184/2400/1088/32`.
 * @example
 * Generate ML-KEM-768 keys, encapsulate, and decapsulate.
 * ```ts
 * import { ml_kem768 } from '@awasm/noble/ml-kem.js';
 * const { secretKey, publicKey } = ml_kem768.keygen();
 * const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
 * const recovered = ml_kem768.decapsulate(cipherText, secretKey);
 * ```
 */
export const ml_kem768: MLKEM = /* @__PURE__ */ (() => createKyber(PARAMS[768]))();

/**
 * ML-KEM-1024 (FIPS 203): Table 2 row `k=4, η1=2, η2=2, du=11, dv=5`; sizes `1568/3168/1568/32`.
 * @example
 * Generate ML-KEM-1024 keys, encapsulate, and decapsulate.
 * ```ts
 * import { ml_kem1024 } from '@awasm/noble/ml-kem.js';
 * const { secretKey, publicKey } = ml_kem1024.keygen();
 * const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey);
 * const recovered = ml_kem1024.decapsulate(cipherText, secretKey);
 * ```
 */
export const ml_kem1024: MLKEM = /* @__PURE__ */ (() => createKyber(PARAMS[1024]))();
