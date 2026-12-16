/**
 * ML-DSA: Module Lattice-based Digital Signature Algorithm from
 * [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final). A.k.a. CRYSTALS-Dilithium.
 * Backed by auditable WASM128 SIMD kernels.
 * @module
 */
import {
  _u8ByteLength,
  abool,
  abytes,
  type CHash,
  checkHash,
  checkOptKeys,
  cleanBytes,
  type CryptoKeys,
  getMessage,
  getMessagePrehash,
  randomBytes,
  type Signer,
  type SigOpts,
  validateSigOpts,
  validateVerOpts,
  type VerOpts,
} from './_pq-utils.ts';
import { mkHash } from './hashes-abstract.ts';
import { shake256 as def_shake256 } from './hashes.ts';
import mod_keccak24 from './targets/wasm/keccak24.js';
import mlDsaWasm from './targets/wasm/ml_dsa.js';

const shake256 = /* @__PURE__ */ mkHash(mod_keccak24, def_shake256, 'wasm');

let _mlDsaBusy = false;
function withMlDsaWasm<T>(fn: (w: ReturnType<typeof mlDsaWasm>) => T): T {
  if (_mlDsaBusy) throw new Error('reentrant WASM call');
  _mlDsaBusy = true;
  let w: ReturnType<typeof mlDsaWasm> | undefined;
  try {
    w = mlDsaWasm();
    return fn(w);
  } finally {
    if (w !== undefined) w.wipe();
    _mlDsaBusy = false;
  }
}

/** Internal ML-DSA options. */
export type DSAInternalOpts = {
  /** Whether `internal.sign` / `internal.verify` receive a caller-supplied 64-byte `mu`. */
  externalMu?: boolean;
};

const INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  'extraEntropy',
  'externalMu',
] as const);
const INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(['externalMu'] as const);

function validateInternalOpts<T extends DSAInternalOpts>(opts: T, allowed: readonly string[]): T {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.externalMu !== undefined) abool(normalized.externalMu, 'opts.externalMu');
  return normalized;
}

/** ML-DSA signer surface with access to the internal message formatting mode. */
export type DSAInternal = CryptoKeys & {
  /** Public byte lengths for signatures and signing randomness. */
  lengths: Signer['lengths'];
  /**
   * Sign a pre-formatted `M'` message or external 64-byte `mu`.
   * @param msg - Message or `mu` bytes.
   * @param secretKey - Secret key bytes.
   * @param opts - Optional signing and internal mode options.
   * @returns Signature bytes.
   */
  sign: (
    msg: Uint8Array,
    secretKey: Uint8Array,
    opts?: Omit<SigOpts, 'context'> & DSAInternalOpts
  ) => Uint8Array<ArrayBuffer>;
  /**
   * Verify a signature against a pre-formatted `M'` message or external 64-byte `mu`.
   * @param sig - Signature bytes.
   * @param msg - Message or `mu` bytes.
   * @param pubKey - Public key bytes.
   * @param opts - Optional internal verification options.
   * @returns `true` if valid, `false` otherwise.
   */
  verify: (sig: Uint8Array, msg: Uint8Array, pubKey: Uint8Array, opts?: DSAInternalOpts) => boolean;
};

/** Public ML-DSA signer surface. */
export type DSA = Signer & {
  /** Internal FIPS 204 signing/verification interface. */
  internal: DSAInternal;
  /** Target NIST collision/security strength in bits. */
  securityLevel: number;
  /**
   * HashML-DSA (FIPS 204 §5.4) variant which signs a pre-hashed message.
   * @param hash - Approved hash, checked against the parameter set security level.
   * @returns Signer which pre-hashes `msg` before formatting `M'`.
   */
  prehash: (hash: CHash) => Signer;
};

const Q = 8380417;
const D = 13;
const GAMMA1_17 = 131072;
const GAMMA1_19 = 524288;
const GAMMA2_1 = Math.floor((Q - 1) / 88) | 0;
const GAMMA2_2 = Math.floor((Q - 1) / 32) | 0;

/** Public ML-DSA parameter-set description. */
export type DSAParam = {
  /** Matrix row count. */
  K: number;
  /** Matrix column count. */
  L: number;
  /** Bit width used when rounding `t`. */
  D: number;
  /** Bound used for the `y` sampling range. */
  GAMMA1: number;
  /** Bound used during decomposition and hints. */
  GAMMA2: number;
  /** Number of non-zero challenge coefficients. */
  TAU: number;
  /** Centered-binomial noise parameter. */
  ETA: number;
  /** Maximum number of hint bits in a signature. */
  OMEGA: number;
};

/** Built-in ML-DSA parameter presets keyed by security categories `2` / `3` / `5`. */
export const PARAMS: Record<string, DSAParam> = /* @__PURE__ */ (() =>
  Object.freeze({
    2: Object.freeze({
      K: 4,
      L: 4,
      D,
      GAMMA1: 2 ** 17,
      GAMMA2: GAMMA2_1,
      TAU: 39,
      ETA: 2,
      OMEGA: 80,
    }),
    3: Object.freeze({
      K: 6,
      L: 5,
      D,
      GAMMA1: 2 ** 19,
      GAMMA2: GAMMA2_2,
      TAU: 49,
      ETA: 4,
      OMEGA: 55,
    }),
    5: Object.freeze({
      K: 8,
      L: 7,
      D,
      GAMMA1: 2 ** 19,
      GAMMA2: GAMMA2_2,
      TAU: 60,
      ETA: 2,
      OMEGA: 75,
    }),
  } as const))();

export type { CHash, CryptoKeys, Signer, SigOpts, VerOpts };

type DilithiumOpts = {
  K: number;
  L: number;
  GAMMA1: number;
  GAMMA2: number;
  TAU: number;
  ETA: number;
  OMEGA: number;
  C_TILDE_BYTES: number;
  CRH_BYTES: number;
  TR_BYTES: number;
  securityLevel: number;
};

function getDilithium(opts: DilithiumOpts): DSA {
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;

  if (![2, 4].includes(ETA)) throw new Error('Wrong ETA');
  if (![GAMMA1_17, GAMMA1_19].includes(GAMMA1)) throw new Error('Wrong GAMMA1');
  if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2)) throw new Error('Wrong GAMMA2');

  const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
  const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
  const PK_LEN = 32 + K * 320;
  const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
  const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
  const MAX_INLINE_MSG = 4096;
  const signRandBytes = 32;

  const internal: DSAInternal = Object.freeze({
    info: Object.freeze({ type: 'internal-ml-dsa' }),
    lengths: Object.freeze({
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: 32,
      signature: SIG_LEN,
      signRand: signRandBytes,
    }),
    keygen: (seed?: Uint8Array) => {
      const randSeed = seed === undefined;
      const s = randSeed ? randomBytes(32) : seed;
      try {
        abytes(s, 32, 'seed');
        return withMlDsaWasm((w) => {
          const seg = w.segments;
          seg.seed.set(s, 0);
          w.keygen(K, L, ETA);
          return {
            publicKey: seg.pk.slice(0, PK_LEN),
            secretKey: seg.sk.slice(0, SK_LEN),
          };
        });
      } finally {
        if (randSeed) cleanBytes(s);
      }
    },
    getPublicKey: (secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
      abytes(secretKey, SK_LEN, 'secretKey');
      return withMlDsaWasm((w) => {
        const seg = w.segments;
        seg.sk.set(secretKey);
        if (w.getPublicKey(K, L, ETA)) {
          throw new Error(`malformed key s1/s2 outside of ETA range [-${ETA}, ${ETA}]`);
        }
        return seg.pk.slice(0, PK_LEN);
      });
    },
    sign: (
      msg: Uint8Array,
      secretKey: Uint8Array,
      opts: SigOpts & DSAInternalOpts = {}
    ): Uint8Array<ArrayBuffer> => {
      opts = validateSigOpts(opts, INTERNAL_SIG_OPT_KEYS);
      opts = validateInternalOpts(opts, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts;
      if (externalMu) abytes(msg, CRH_BYTES, 'mu');
      else abytes(msg, undefined, 'msg');
      const ownRnd = random === false || random === undefined;
      const rnd =
        random === false
          ? new Uint8Array(32)
          : random === undefined
            ? randomBytes(signRandBytes)
            : (random as Uint8Array);
      let computedMu: Uint8Array | undefined;
      try {
        abytes(rnd, 32, 'extraEntropy');
        abytes(secretKey, SK_LEN, 'secretKey');
        return withMlDsaWasm((w) => {
          const seg = w.segments;
          seg.sk.set(secretKey);
          seg.rnd.set(rnd);
          let hasMu = 0;
          let msgLen = 0;
          const mLen = _u8ByteLength(msg);
          if (externalMu) {
            seg.mu.set(msg);
            hasMu = 1;
          } else if (mLen <= MAX_INLINE_MSG) {
            seg.msg.set(msg);
            msgLen = mLen;
          } else {
            const tr = seg.sk.subarray(64, 64 + TR_BYTES);
            computedMu = shake256.chunks([tr, msg], { dkLen: CRH_BYTES });
            seg.mu.set(computedMu);
            hasMu = 1;
          }
          const err = w.sign(K, L, ETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES, hasMu, msgLen);
          if (err === 1) {
            throw new Error(`malformed key s1/s2 outside of ETA range [-${ETA}, ${ETA}]`);
          }
          if (err !== 0) {
            throw new Error('signing failed: rejection sampling exceeded limit');
          }
          return seg.sig.slice(0, SIG_LEN);
        });
      } finally {
        if (ownRnd) cleanBytes(rnd);
        if (computedMu !== undefined) cleanBytes(computedMu);
      }
    },
    verify: (
      sig: Uint8Array,
      msg: Uint8Array,
      publicKey: Uint8Array,
      opts: DSAInternalOpts = {}
    ) => {
      opts = validateInternalOpts(opts, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts;
      if (externalMu) abytes(msg, CRH_BYTES, 'mu');
      else abytes(msg, undefined, 'msg');
      abytes(publicKey, PK_LEN, 'publicKey');
      abytes(sig, SIG_LEN, 'signature');
      return withMlDsaWasm((w) => {
        const seg = w.segments;
        seg.sig.set(sig);
        seg.pk.set(publicKey);
        let hasMu = 0;
        let msgLen = 0;
        const mLen = _u8ByteLength(msg);
        if (externalMu) {
          seg.mu.set(msg);
          hasMu = 1;
        } else if (mLen <= MAX_INLINE_MSG) {
          seg.msg.set(msg);
          msgLen = mLen;
        } else {
          const tr = shake256(seg.pk.subarray(0, PK_LEN), { dkLen: TR_BYTES });
          const mu = shake256.chunks([tr, msg], { dkLen: CRH_BYTES });
          seg.mu.set(mu);
          hasMu = 1;
        }
        return w.verify(K, L, ETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES, hasMu, msgLen) === 1;
      });
    },
  });

  return Object.freeze({
    info: Object.freeze({ type: 'ml-dsa' }),
    internal,
    securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg: Uint8Array, secretKey: Uint8Array, opts: SigOpts = {}): Uint8Array<ArrayBuffer> => {
      opts = validateSigOpts(opts);
      const M = getMessage(msg, opts.context);
      try {
        return internal.sign(M, secretKey, {
          extraEntropy: opts.extraEntropy,
          externalMu: false,
        });
      } finally {
        cleanBytes(M);
      }
    },
    verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts: VerOpts = {}) => {
      opts = validateVerOpts(opts);
      abytes(sig, undefined, 'signature');
      return internal.verify(sig, getMessage(msg, opts.context), publicKey, { externalMu: false });
    },
    prehash: (hash: CHash): Signer => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: 'hashml-dsa' }),
        securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (
          msg: Uint8Array,
          secretKey: Uint8Array,
          opts: SigOpts = {}
        ): Uint8Array<ArrayBuffer> => {
          opts = validateSigOpts(opts);
          const M = getMessagePrehash(rawHash, msg, opts.context);
          try {
            return internal.sign(M, secretKey, {
              extraEntropy: opts.extraEntropy,
              externalMu: false,
            });
          } finally {
            cleanBytes(M);
          }
        },
        verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts: VerOpts = {}) => {
          opts = validateVerOpts(opts);
          abytes(sig, undefined, 'signature');
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts.context), publicKey, {
            externalMu: false,
          });
        },
      });
    },
  });
}

/**
 * ML-DSA-44 (FIPS 204) for 128-bit security level.
 * @example
 * Generate ML-DSA-44 keys, sign one message, and verify the signature.
 * ```ts
 * import { ml_dsa44 } from '@awasm/noble/ml-dsa.js';
 * const { secretKey, publicKey } = ml_dsa44.keygen();
 * const msg = new TextEncoder().encode('hello awasm');
 * const sig = ml_dsa44.sign(msg, secretKey);
 * const isValid = ml_dsa44.verify(sig, msg, publicKey);
 * ```
 */
export const ml_dsa44: DSA = /* @__PURE__ */ (() =>
  getDilithium({
    ...PARAMS[2],
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 32,
    securityLevel: 128,
  }))();

/**
 * ML-DSA-65 (FIPS 204) for 192-bit security level.
 * @example
 * Generate ML-DSA-65 keys, sign one message, and verify the signature.
 * ```ts
 * import { ml_dsa65 } from '@awasm/noble/ml-dsa.js';
 * const { secretKey, publicKey } = ml_dsa65.keygen();
 * const msg = new TextEncoder().encode('hello awasm');
 * const sig = ml_dsa65.sign(msg, secretKey);
 * const isValid = ml_dsa65.verify(sig, msg, publicKey);
 * ```
 */
export const ml_dsa65: DSA = /* @__PURE__ */ (() =>
  getDilithium({
    ...PARAMS[3],
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 48,
    securityLevel: 192,
  }))();

/**
 * ML-DSA-87 (FIPS 204) for 256-bit security level.
 * @example
 * Generate ML-DSA-87 keys, sign one message, and verify the signature.
 * ```ts
 * import { ml_dsa87 } from '@awasm/noble/ml-dsa.js';
 * const { secretKey, publicKey } = ml_dsa87.keygen();
 * const msg = new TextEncoder().encode('hello awasm');
 * const sig = ml_dsa87.sign(msg, secretKey);
 * const isValid = ml_dsa87.verify(sig, msg, publicKey);
 * ```
 */
export const ml_dsa87: DSA = /* @__PURE__ */ (() =>
  getDilithium({
    ...PARAMS[5],
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 64,
    securityLevel: 256,
  }))();
