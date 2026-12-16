import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, notDeepStrictEqual as notEql, throws } from 'node:assert';
import { abytes, randomBytes, splitCoder } from '../src/_pq-utils.ts';
import {
  __tests as falconTests,
  falcon1024,
  falcon1024padded,
  falcon512,
  falcon512padded,
} from '../src/falcon.ts';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '../src/ml-dsa.ts';
import { ml_kem1024, ml_kem512, ml_kem768 } from '../src/ml-kem.ts';
import {
  slh_dsa_sha2_128f,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
  slh_dsa_shake_128f,
  slh_dsa_shake_128s,
  slh_dsa_shake_192f,
  slh_dsa_shake_192s,
  slh_dsa_shake_256f,
  slh_dsa_shake_256s,
} from '../src/slh-dsa.ts';
import * as wasmRoot from '../src/wasm.ts';
import * as wasmThreadsRoot from '../src/wasm_threads.ts';
import mlDsaWasm from '../src/targets/wasm/ml_dsa.js';
import { startTests } from './platforms.ts';

describe('Post-Quantum (ML-KEM, ML-DSA, SLH-DSA, Falcon)', () => {
  should('exports match across root wasm, wasm_threads, and subpath entrypoints', () => {
    eql(wasmRoot.ml_kem512, ml_kem512);
    eql(wasmRoot.ml_kem768, ml_kem768);
    eql(wasmRoot.ml_kem1024, ml_kem1024);
    eql(wasmRoot.ml_dsa44, ml_dsa44);
    eql(wasmRoot.ml_dsa65, ml_dsa65);
    eql(wasmRoot.ml_dsa87, ml_dsa87);
    eql(wasmRoot.slh_dsa_sha2_128f, slh_dsa_sha2_128f);
    eql(wasmRoot.slh_dsa_shake_128f, slh_dsa_shake_128f);
    eql(wasmRoot.falcon512, falcon512);
    eql(wasmRoot.falcon1024, falcon1024);
    eql(wasmRoot.falcon512padded, falcon512padded);
    eql(wasmRoot.falcon1024padded, falcon1024padded);
    eql(wasmThreadsRoot.ml_kem768, ml_kem768);
    eql(wasmThreadsRoot.ml_dsa65, ml_dsa65);
    eql(wasmThreadsRoot.falcon512, falcon512);
    notEql(wasmThreadsRoot.slh_dsa_sha2_128f, slh_dsa_sha2_128f);
    notEql(wasmThreadsRoot.slh_dsa_shake_128f, slh_dsa_shake_128f);
  });

  describe('ML-KEM', () => {
    for (const [name, kem] of [
      ['ml_kem512', ml_kem512],
      ['ml_kem768', ml_kem768],
      ['ml_kem1024', ml_kem1024],
    ] as const) {
      should(`${name}: keygen, getPublicKey, encapsulate, decapsulate, prepared`, () => {
        const seed = new Uint8Array(64).fill(7);
        const msg = new Uint8Array(32).fill(9);
        const keys = kem.keygen(seed);
        eql(keys.publicKey.length, kem.lengths.publicKey);
        eql(keys.secretKey.length, kem.lengths.secretKey);
        eql(kem.getPublicKey(keys.secretKey), keys.publicKey);

        const { cipherText, sharedSecret } = kem.encapsulate(keys.publicKey, msg);
        eql(cipherText.length, kem.lengths.cipherText);
        eql(sharedSecret.length, 32);
        eql(kem.decapsulate(cipherText, keys.secretKey), sharedSecret);

        // Implicit rejection on corrupted ciphertext
        const badCt = cipherText.slice();
        badCt[0] ^= 1;
        const rejected = kem.decapsulate(badCt, keys.secretKey);
        eql(rejected.length, 32);
        notEql(rejected, sharedSecret);

        // Prepared public key parity & clean()
        const prep = kem.prepare(keys.publicKey);
        const pEnc = prep.encapsulate(msg);
        eql(pEnc.cipherText, cipherText);
        eql(pEnc.sharedSecret, sharedSecret);
        eql(prep.decapsulate(cipherText, keys.secretKey), sharedSecret);
        eql(prep.decapsulate(badCt, keys.secretKey), rejected);
        prep.clean();
        throws(() => prep.encapsulate(msg));
        throws(() => prep.decapsulate(cipherText, keys.secretKey));

        // Bad public key modulus (>= Q)
        const badPk = keys.publicKey.slice();
        badPk[0] = 0xff;
        badPk[1] = 0x0f;
        throws(() => kem.encapsulate(badPk), /modulus/);
        throws(() => kem.prepare(badPk), /modulus/);

        // Bad secretKey hash check
        const badSk = keys.secretKey.slice();
        badSk[badSk.length - 33] ^= 1;
        throws(() => kem.decapsulate(cipherText, badSk), /hash check/);
      });
    }
  });

  describe('ML-DSA', () => {
    for (const [name, dsa] of [
      ['ml_dsa44', ml_dsa44],
      ['ml_dsa65', ml_dsa65],
      ['ml_dsa87', ml_dsa87],
    ] as const) {
      should(
        `${name}: keygen, sign/verify (short, 4096B, >4096B, context, prehash, externalMu)`,
        () => {
          const seed = new Uint8Array(32).fill(11);
          const keys = dsa.keygen(seed);
          eql(keys.publicKey.length, dsa.lengths.publicKey);
          eql(keys.secretKey.length, dsa.lengths.secretKey);
          eql(dsa.getPublicKey(keys.secretKey), keys.publicKey);

          for (const msg of [
            new Uint8Array(0),
            new Uint8Array([1, 2, 3, 4]),
            new Uint8Array(4096).fill(0x55),
            new Uint8Array(5000).fill(0xaa),
          ]) {
            const sig = dsa.sign(msg, keys.secretKey, { extraEntropy: false });
            eql(sig.length, dsa.lengths.signature);
            eql(dsa.verify(sig, msg, keys.publicKey), true);
            const bad = sig.slice();
            bad[0] ^= 1;
            eql(dsa.verify(bad, msg, keys.publicKey), false);
          }

          // Context separation
          const ctx = new Uint8Array([1, 2, 3]);
          const msg = new Uint8Array([4, 5, 6]);
          const sigCtx = dsa.sign(msg, keys.secretKey, { context: ctx, extraEntropy: false });
          eql(dsa.verify(sigCtx, msg, keys.publicKey, { context: ctx }), true);
          eql(dsa.verify(sigCtx, msg, keys.publicKey), false);

          // Prehash using @awasm/noble sha512
          const ph = dsa.prehash(wasmRoot.sha512);
          const sigPh = ph.sign(msg, keys.secretKey, { context: ctx, extraEntropy: false });
          eql(ph.verify(sigPh, msg, keys.publicKey, { context: ctx }), true);
          eql(dsa.verify(sigPh, msg, keys.publicKey, { context: ctx }), false);

          // External mu
          const mu = new Uint8Array(64).fill(0x33);
          const sigMu = dsa.internal.sign(mu, keys.secretKey, {
            externalMu: true,
            extraEntropy: false,
          });
          eql(dsa.internal.verify(sigMu, mu, keys.publicKey, { externalMu: true }), true);
        }
      );
    }
  });

  describe('SLH-DSA (wasm + wasm_threads)', () => {
    const fastPairs = [
      ['sha2_128f', slh_dsa_sha2_128f, wasmThreadsRoot.slh_dsa_sha2_128f],
      ['sha2_192f', slh_dsa_sha2_192f, wasmThreadsRoot.slh_dsa_sha2_192f],
      ['sha2_256f', slh_dsa_sha2_256f, wasmThreadsRoot.slh_dsa_sha2_256f],
      ['shake_128f', slh_dsa_shake_128f, wasmThreadsRoot.slh_dsa_shake_128f],
      ['shake_192f', slh_dsa_shake_192f, wasmThreadsRoot.slh_dsa_shake_192f],
      ['shake_256f', slh_dsa_shake_256f, wasmThreadsRoot.slh_dsa_shake_256f],
    ] as const;

    should(
      'single-threaded and wasm_threads produce byte-identical keys and signatures',
      async () => {
        if (!process.env.NO_THREADS) {
          const { init } = await import('../src/slh-dsa-threads.ts');
          await init();
        }
        const msg = new Uint8Array(41).fill(0x77);
        const ctx = new Uint8Array([9, 8]);
        for (const [name, single, mt] of fastPairs) {
          const seed = randomBytes(single.lengths.seed!);
          const ks = single.keygen(seed);
          eql(single.getPublicKey(ks.secretKey), ks.publicKey, `${name} getPublicKey`);
          const sigS = single.sign(msg, ks.secretKey, { extraEntropy: false, context: ctx });
          eql(single.verify(sigS, msg, ks.publicKey, { context: ctx }), true, `${name} verify`);
          const bad = sigS.slice();
          bad[bad.length - 1] ^= 1;
          eql(single.verify(bad, msg, ks.publicKey, { context: ctx }), false, `${name} damaged`);

          if (!process.env.NO_THREADS) {
            const km = mt.keygen(seed);
            eql(km.publicKey, ks.publicKey, `${name} mt pk`);
            eql(km.secretKey, ks.secretKey, `${name} mt sk`);
            const sigM = mt.sign(msg, km.secretKey, { extraEntropy: false, context: ctx });
            eql(sigM, sigS, `${name} mt sig`);
            eql(mt.verify(sigM, msg, km.publicKey, { context: ctx }), true, `${name} mt verify`);
            eql(mt.verify(bad, msg, km.publicKey, { context: ctx }), false, `${name} mt damaged`);
          }
        }
        // Smoke check small variants (128s, 192s, 256s) keygen + getPublicKey + prehash
        for (const s of [
          slh_dsa_sha2_128s,
          slh_dsa_sha2_192s,
          slh_dsa_sha2_256s,
          slh_dsa_shake_128s,
          slh_dsa_shake_192s,
          slh_dsa_shake_256s,
        ]) {
          const k = s.keygen(new Uint8Array(s.lengths.seed!).fill(1));
          eql(s.getPublicKey(k.secretKey), k.publicKey);
        }
        const ph = slh_dsa_sha2_128f.prehash(wasmRoot.sha256);
        const k = slh_dsa_sha2_128f.keygen(new Uint8Array(48).fill(2));
        const pSig = ph.sign(msg, k.secretKey, { extraEntropy: false });
        eql(ph.verify(pSig, msg, k.publicKey), true);
      }
    );
  });

  describe('Falcon', () => {
    for (const [name, scheme] of [
      ['falcon512', falcon512],
      ['falcon1024', falcon1024],
      ['falcon512padded', falcon512padded],
      ['falcon1024padded', falcon1024padded],
    ] as const) {
      should(`${name}: keygen, detached, attached, internal, deterministic`, () => {
        const seed = new Uint8Array(48).fill(3);
        const keys = scheme.keygen(seed);
        eql(scheme.getPublicKey(keys.secretKey), keys.publicKey);

        const msg = new Uint8Array([1, 2, 3, 4, 5]);
        const sig1 = scheme.sign(msg, keys.secretKey, { extraEntropy: false });
        const sig2 = scheme.sign(msg, keys.secretKey, { extraEntropy: false });
        eql(sig1, sig2);
        eql(scheme.verify(sig1, msg, keys.publicKey), true);
        const bad = sig1.slice();
        bad[bad.length - 1] ^= 1;
        eql(scheme.verify(bad, msg, keys.publicKey), false);

        // Long message (> 4096 B) exercises streaming hashToPoint
        const longMsg = new Uint8Array(5000).fill(0x22);
        const longSig = scheme.sign(longMsg, keys.secretKey, { extraEntropy: false });
        eql(scheme.verify(longSig, longMsg, keys.publicKey), true);

        // Attached seal/open
        const sealed = scheme.attached.seal(msg, keys.secretKey, { extraEntropy: false });
        eql(scheme.attached.open(sealed, keys.publicKey), msg);
        const badSealed = sealed.slice();
        badSealed[badSealed.length - 1] ^= 1;
        throws(() => scheme.attached.open(badSealed, keys.publicKey));
      });
    }

    should(
      'Falcon-1024 verifyPoint does not overflow i32 in _nttInverseQ on large-NTT-peak inputs',
      () => {
        const N = 1024;
        const Q = 12289;
        const mulNegacyclicQ = (h: Uint16Array, s2: Int16Array): Uint16Array => {
          const out = new Uint16Array(N);
          for (let k = 0; k < N; k++) {
            let sum = 0;
            for (let i = 0; i <= k; i++) sum += h[i] * s2[k - i];
            for (let i = k + 1; i < N; i++) sum -= h[i] * s2[k + N - i];
            out[k] = ((sum % Q) + Q) % Q;
          }
          return out;
        };
        const pkCoder = falconTests.falcon1024.publicKeyCoder;
        const cases: [Uint16Array, Int16Array][] = [
          [new Uint16Array(N).fill(Q - 1), new Int16Array(N).fill(12)],
          [
            Uint16Array.from({ length: N }, (_, i) => (i & 1 ? 6144 : Q - 1)),
            Int16Array.from({ length: N }, (_, i) => (i % 4 === 0 ? 200 : -150)),
          ],
        ];
        for (const [h, s2] of cases) {
          const pk = pkCoder.encode(h);
          const c0 = mulNegacyclicQ(h, s2);
          eql(falcon1024.internal.verify(s2, c0, pk), true);
          const badC0 = c0.slice();
          for (let i = 0; i < N; i++) badC0[i] = (badC0[i] + 3000) % Q;
          eql(falcon1024.internal.verify(s2, badC0, pk), false);
        }
      }
    );
  });

  describe('PQ security regressions', () => {
    should('rejects Proxy and forged .length Uint8Array inputs across all PQ schemes', () => {
      const makeForgedLen = (realLen: number, fakeLen: number) => {
        const b = new Uint8Array(realLen);
        Object.defineProperty(b, 'length', { value: fakeLen });
        return b;
      };
      throws(() => abytes(new Proxy(new Uint8Array(32), {}), 32), TypeError);
      throws(() => abytes(makeForgedLen(1, 32), 32), RangeError);

      const kemKeys = ml_kem512.keygen(new Uint8Array(64).fill(1));
      throws(() => ml_kem512.encapsulate(new Proxy(kemKeys.publicKey, {})), TypeError);
      throws(
        () => ml_kem512.encapsulate(makeForgedLen(1, ml_kem512.lengths.publicKey!)),
        RangeError
      );

      const dsaKeys = ml_dsa44.keygen(new Uint8Array(32).fill(2));
      throws(() => ml_dsa44.sign(new Proxy(new Uint8Array(4), {}), dsaKeys.secretKey), TypeError);
      throws(
        () => ml_dsa44.sign(new Uint8Array([1]), makeForgedLen(1, ml_dsa44.lengths.secretKey!)),
        RangeError
      );

      const slhKeys = slh_dsa_sha2_128f.keygen(new Uint8Array(48).fill(3));
      throws(
        () => slh_dsa_sha2_128f.sign(new Proxy(new Uint8Array(4), {}), slhKeys.secretKey),
        TypeError
      );
      throws(
        () =>
          slh_dsa_sha2_128f.sign(
            new Uint8Array([1]),
            makeForgedLen(1, slh_dsa_sha2_128f.lengths.secretKey!)
          ),
        RangeError
      );

      const fKeys = falcon512.keygen(new Uint8Array(48).fill(4));
      const fSig = falcon512.sign(new Uint8Array([1, 2, 3]), fKeys.secretKey, {
        extraEntropy: false,
      });
      throws(() => falcon512.verify(fSig, makeForgedLen(4, 10000), fKeys.publicKey), RangeError);
      throws(
        () => falcon512.verify(fSig, new Proxy(new Uint8Array(4), {}), fKeys.publicKey),
        TypeError
      );
    });

    should('blocks reentrant WASM singleton calls and recovers cleanly', () => {
      const keys = ml_dsa44.keygen(new Uint8Array(32).fill(5));
      let reads = 0;
      const msg = new Uint8Array(5000).fill(0x42);
      Object.defineProperty(msg, 'length', {
        get() {
          reads++;
          if (reads === 3) ml_dsa44.keygen(new Uint8Array(32).fill(6));
          return 5000;
        },
      });
      throws(
        () => ml_dsa44.internal.sign(msg, keys.secretKey, { extraEntropy: false }),
        /reentrant WASM call/
      );
      const sig = ml_dsa44.sign(new Uint8Array([9, 8, 7]), keys.secretKey, { extraEntropy: false });
      eql(ml_dsa44.verify(sig, new Uint8Array([9, 8, 7]), keys.publicKey), true);
    });

    should('ML-DSA caps rejection sampling at kappa < 65536 and returns error code 2', () => {
      const sk = new Uint8Array(ml_dsa44.lengths.secretKey!);
      sk.fill(0x22, 128, 128 + 768);
      sk.fill(0x00, 896);
      const w = mlDsaWasm();
      try {
        w.segments.sk.set(sk);
        w.segments.rnd.fill(0);
        w.segments.msg.set([1, 2, 3], 0);
        eql(w.sign(4, 4, 2, 131072, 95232, 39, 0, 32, 0, 3), 2);
      } finally {
        w.wipe();
      }
    });

    should('splitCoder.decode wipes previously decoded sub-coder buffers on error', () => {
      let leaked: Uint8Array | undefined;
      const first = {
        bytesLen: 4,
        encode: (b: Uint8Array) => b.slice(),
        decode: (b: Uint8Array) => {
          leaked = b.slice();
          return leaked;
        },
      };
      const second = {
        bytesLen: 4,
        encode: (b: Uint8Array) => b.slice(),
        decode: () => {
          throw new Error('boom');
        },
      };
      const coder = splitCoder('test', first, second);
      const input = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
      throws(() => coder.decode(input), /boom/);
      eql(leaked, new Uint8Array(4));
      eql(input, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
    });
  });
});

startTests(import.meta.url);
