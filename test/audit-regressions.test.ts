import {
  cbc as nobleCbc,
  ctr as nobleCtr,
  ecb as nobleEcb,
  gcm as nobleGcm,
  gcmsiv as nobleGcmsiv,
} from '@noble/ciphers/aes.js';
import { chacha20 as nobleChacha20 } from '@noble/ciphers/chacha.js';
import { xsalsa20poly1305 as nobleXsalsa } from '@noble/ciphers/salsa.js';
import { blake3 as nobleBlake3 } from '@noble/hashes/blake3.js';
import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, ok, throws } from 'node:assert';
import { createCipheriv, createDecipheriv } from 'node:crypto';
import * as wasm from '../src/wasm.ts';
import * as wasmThreads from '../src/wasm_threads.ts';
import modAesGcmWasm from '../src/targets/wasm/aes_gcm.js';
import modArgon2Wasm from '../src/targets/wasm/argon2.js';
import modChachaPolyWasm from '../src/targets/wasm/chacha_poly1305.js';
import modSalsaPolyWasm from '../src/targets/wasm/salsa_poly1305.js';
import modScryptWasm from '../src/targets/wasm/scrypt.js';
import modChachaPolyThreads from '../src/targets/wasm_threads/chacha_poly1305.js';
import modSalsaPolyThreads from '../src/targets/wasm_threads/salsa_poly1305.js';
import { WP } from '../src/workers.ts';
import { startTests } from './platforms.ts';

function pattern(len: number, seed: number): Uint8Array {
  const out = new Uint8Array(len);
  // Sparse deterministic fill so multi-MiB test buffers initialize in < 1ms.
  for (let i = 0; i < len; i += 251) out[i] = (i * 31 + seed) & 0xff;
  if (len > 0) {
    out[0] = (seed ^ 0x5a) & 0xff;
    out[len - 1] = (seed ^ 0xa5) & 0xff;
  }
  return out;
}

// Independent RFC 5297 AES-128-SIV S2V tag reference built on Node crypto.
function s2vTagRef(k1: Uint8Array, msg: Uint8Array): Uint8Array {
  const aesEcb = (k: Uint8Array, blk: Uint8Array) => {
    const c = createCipheriv('aes-128-ecb', k, null);
    c.setAutoPadding(false);
    return Buffer.concat([c.update(blk), c.final()]);
  };
  const dbl = (b: Uint8Array) => {
    const out = new Uint8Array(16);
    let carry = 0;
    for (let i = 15; i >= 0; i--) {
      out[i] = ((b[i] << 1) | carry) & 0xff;
      carry = b[i] >>> 7;
    }
    if (carry) out[15] ^= 0x87;
    return out;
  };
  const cmac = (k: Uint8Array, data: Uint8Array) => {
    const L = aesEcb(k, new Uint8Array(16));
    const K1 = dbl(L);
    const K2 = dbl(K1);
    const n = data.length === 0 ? 1 : Math.ceil(data.length / 16);
    const complete = data.length > 0 && data.length % 16 === 0;
    const last = new Uint8Array(16);
    const lastOff = (n - 1) * 16;
    if (complete) {
      for (let i = 0; i < 16; i++) last[i] = data[lastOff + i] ^ K1[i];
    } else {
      const rem = data.length - lastOff;
      last.set(data.subarray(lastOff));
      last[rem] = 0x80;
      for (let i = 0; i < 16; i++) last[i] ^= K2[i];
    }
    let X: Uint8Array = new Uint8Array(16);
    if (n > 1) {
      const c = createCipheriv('aes-128-cbc', k, X);
      c.setAutoPadding(false);
      const prefix = c.update(data.subarray(0, lastOff));
      X = prefix.subarray(prefix.length - 16);
    }
    const xored = new Uint8Array(16);
    for (let i = 0; i < 16; i++) xored[i] = X[i] ^ last[i];
    return new Uint8Array(aesEcb(k, xored));
  };
  const D = cmac(k1, new Uint8Array(16));
  const T = new Uint8Array(msg);
  for (let i = 0; i < 16; i++) T[T.length - 16 + i] ^= D[i];
  return cmac(k1, T);
}

describe('audit correctness regressions', () => {
  const key16 = new Uint8Array(16).fill(0x11);
  const key32 = new Uint8Array(32).fill(0x22);
  const nonce12 = new Uint8Array(12).fill(0x33);
  const nonce16 = new Uint8Array(16).fill(0x44);
  const nonce24 = new Uint8Array(24).fill(0x55);

  should(
    'aes_gcm / aes_gcmsiv / aes_siv partial last block above half-buffer (> 5 MiB)',
    async () => {
      await WP.waitOnline();
      const msg = pattern(6 * 1024 * 1024 + 1, 7);
      const expGcm = nobleGcm(key16, nonce12).encrypt(msg);
      const expGcmSiv = nobleGcmsiv(key16, nonce12).encrypt(msg);

      for (const target of [wasm, wasmThreads]) {
        const ctGcm = target.gcm(key16, nonce12).encrypt(msg);
        eql(ctGcm, expGcm);
        eql(target.gcm(key16, nonce12).decrypt(ctGcm), msg);

        const ctGcmSiv = target.gcmsiv(key16, nonce12).encrypt(msg);
        eql(ctGcmSiv, expGcmSiv);
        eql(target.gcmsiv(key16, nonce12).decrypt(ctGcmSiv), msg);

        const ctSiv = target.aessiv(key32).encrypt(msg);
        eql(target.aessiv(key32).decrypt(ctSiv), msg);

        // Large partial AAD > 5 MiB exercises aes_siv.aadBlocks padding range.
        const ptSmall = pattern(19, 13);
        const ctSivAad = target.aessiv(key32, msg).encrypt(ptSmall);
        eql(target.aessiv(key32, msg).decrypt(ctSivAad), ptSmall);
      }
    }
  );

  should(
    'aes_siv multi-chunk messages ending in 1..17 bytes past 10 MiB match RFC 5297 S2V',
    async () => {
      await WP.waitOnline();
      const base10m = 10 * 1024 * 1024;
      for (const extra of [1, 5, 15, 16, 17]) {
        const msg = pattern(base10m + extra, extra);
        const expTag = s2vTagRef(key32.subarray(0, 16), msg);
        const ctWasm = wasm.aessiv(key32).encrypt(msg);
        eql(ctWasm.subarray(0, 16), expTag);
        eql(wasmThreads.aessiv(key32).decrypt(ctWasm), msg);
      }
    }
  );

  should('poly1305 polyFinish propagates H[0]->H[1..4] carry cleanly when H[4] >= 2^26', () => {
    const cases: { limbs: bigint[]; expected: bigint }[] = [
      // H[4] = 2^26 carries 1 -> H[0] += 5 -> carries 1 into H[1] = 2^26 - 1 -> H[1] = 2^26 with odd H[2]
      {
        limbs: [BigInt((1 << 26) - 3), BigInt((1 << 26) - 1), 1n, 0n, BigInt(1 << 26)],
        expected: 2n * (1n << 52n) + 2n,
      },
      // H[4] = 2^26 carries 1 -> H[0] += 5 -> cascades through H[1..3] into H[4] = 1 (< 2^26)
      {
        limbs: [
          BigInt((1 << 26) - 3),
          BigInt((1 << 26) - 1),
          BigInt((1 << 26) - 1),
          BigInt((1 << 26) - 1),
          BigInt(1 << 26),
        ],
        expected: (1n << 104n) + 2n,
      },
      // Full cascade through H[1..4] into H[4] = 2^26 (H = 2^130 + 2 >= 2^130 - 5) -> selects G = 7
      {
        limbs: [
          BigInt((1 << 26) - 3),
          BigInt((1 << 26) - 1),
          BigInt((1 << 26) - 1),
          BigInt((1 << 26) - 1),
          BigInt((1 << 27) - 1),
        ],
        expected: 7n,
      },
    ];
    for (const getMod of [
      modChachaPolyWasm,
      modSalsaPolyWasm,
      modChachaPolyThreads,
      modSalsaPolyThreads,
    ]) {
      const m = getMod();
      for (const tc of cases) {
        const hView = new BigUint64Array(
          m.segments['state.poly.h'].buffer,
          m.segments['state.poly.h'].byteOffset,
          5
        );
        for (let i = 0; i < 5; i++) hView[i] = tc.limbs[i];
        m.macFinish();
        const got = new Uint8Array(m.segments['state.poly.tag']);
        const exp = new Uint8Array(16);
        let v = tc.expected;
        for (let i = 0; i < 16; i++) {
          exp[i] = Number(v & 0xffn);
          v >>= 8n;
        }
        m.reset(0);
        eql(got, exp);
      }
    }
  });

  should('aes_gcm non-threads _ghashBlocks honors non-zero bufOff', () => {
    const m = modAesGcmWasm();
    const buf = m.segments.buffer;
    for (const left of [0, 7]) {
      const blocks = 4;
      const byteLen = blocks * 16 - left;
      const pt = pattern(byteLen, 41 + left);
      const bufOff = 100;

      m.segments['state.key'].set(key16);
      m.segments['state.nonce'].set(nonce12);
      m.encryptInit(16, 12, 0, 0, 0, 0);
      m.aadInit();
      buf.fill(0xa5, 0, blocks * 16);
      buf.set(pt, bufOff * 16);
      const mask = m.encryptBlocksStart(bufOff, blocks);
      m.encryptBlocksJoin(mask, bufOff, blocks, 1, left);
      m.tagFinish();
      const gotTag = new Uint8Array(m.segments['state.tag']);
      m.reset((bufOff + blocks) * 16);

      const exp = nobleGcm(key16, nonce12).encrypt(pt);
      eql(gotTag, exp.subarray(byteLen));
    }
  });

  should('StreamCipher clone() and _cloneInto() preserve offsetUsed on xsalsa20poly1305', () => {
    const part1 = pattern(80, 1);
    const part2 = pattern(50, 2);
    const full = new Uint8Array(130);
    full.set(part1, 0);
    full.set(part2, 80);
    const exp = nobleXsalsa(key32, nonce24).encrypt(full);

    for (const target of [wasm, wasmThreads]) {
      const st = (target.xsalsa20poly1305(key32, nonce24).encrypt as any).create();
      const c1 = st.update(part1);
      const cloned = st.clone();
      const reused = (target.xsalsa20poly1305(key32, nonce24).encrypt as any).create();
      st._cloneInto(reused);

      for (const s of [st, cloned, reused]) {
        const c2 = s.update(part2);
        const fin = s.finish();
        const combined = new Uint8Array(16 + c1.length + c2.length + fin.data.length);
        combined.set(fin.tag, 0);
        combined.set(c1, 16);
        combined.set(c2, 16 + c1.length);
        combined.set(fin.data, 16 + c1.length + c2.length);
        eql(combined, exp);
      }
    }
  });

  should(
    'StreamCipher.update() handles > 10 MiB single chunk with holdLast (cbc/ecb decrypt)',
    () => {
      const bigPlain = pattern(10 * 1024 * 1024 + 512 * 1024 + 7, 9);
      const ctCbc = nobleCbc(key16, nonce16).encrypt(bigPlain);
      const ctEcb = nobleEcb(key16).encrypt(bigPlain);

      const decCbc = (wasm.cbc(key16, nonce16).decrypt as any).create();
      const p1 = decCbc.update(ctCbc);
      const p2 = decCbc.finish().data;
      const outCbc = new Uint8Array(p1.length + p2.length);
      outCbc.set(p1, 0);
      outCbc.set(p2, p1.length);
      eql(outCbc, bigPlain);

      const decEcb = (wasm.ecb(key16).decrypt as any).create();
      const e1 = decEcb.update(ctEcb);
      const e2 = decEcb.finish().data;
      const outEcb = new Uint8Array(e1.length + e2.length);
      outEcb.set(e1, 0);
      outEcb.set(e2, e1.length);
      eql(outEcb, bigPlain);
    }
  );

  should('hashes reject dkLen and outPos > 2^32 instead of truncating via | 0', () => {
    const msg = new Uint8Array([1, 2, 3]);
    for (const target of [wasm, wasmThreads]) {
      throws(() => target.sha256(msg, { dkLen: 0x100000004 }), RangeError);
      throws(() => target.sha256.parallel([msg], { dkLen: 0x100000004 }), RangeError);
      throws(() => target.sha256.create({ dkLen: 0x100000004 }), RangeError);
      throws(
        () => target.shake256(msg, { out: new Uint8Array(16), dkLen: 0x100000004 }),
        RangeError
      );
      const out = new Uint8Array(32).fill(0xee);
      throws(() => target.sha256(msg, { out, outPos: 0x100000000 }), RangeError);
      eql(out, new Uint8Array(32).fill(0xee));
    }
  });

  should('scrypt rejects N = 2^32 with N validation error', () => {
    throws(
      () =>
        wasm.scrypt(new Uint8Array(1), new Uint8Array(1), { N: 2 ** 32, r: 1, p: 1, maxmem: 1024 }),
      /N must be/
    );
  });

  should('argon2 and scrypt zeroize WASM segments when onProgress throws', async () => {
    const pass = new Uint8Array(8).fill(0xab);
    const salt = new Uint8Array(8).fill(0xcd);
    throws(() =>
      wasm.argon2id(pass, salt, {
        t: 1,
        m: 16,
        p: 1,
        onProgress: () => {
          throw new Error('abort-argon2');
        },
      })
    );
    const mA = modArgon2Wasm();
    ok(!mA.segments.inputBlocks.some((b: number) => b !== 0));
    ok(!mA.segments.refBlocks.some((b: number) => b !== 0));
    ok(!mA.segments.indices.some((b: number) => b !== 0));
    ok(!mA.segments.refIndices.some((b: number) => b !== 0));

    throws(() =>
      wasm.scrypt(pass, salt, {
        N: 16,
        r: 1,
        p: 1,
        onProgress: () => {
          throw new Error('abort-scrypt');
        },
      })
    );
    const mS = modScryptWasm();
    ok(!mS.segments.output.some((b: number) => b !== 0));
    ok(!mS.segments.xorInput.some((b: number) => b !== 0));
  });

  should('StreamCipher tracks cumulative counter overflow across updates and clones', () => {
    for (const [name, fn, nLen] of [
      ['chacha20', wasmThreads.chacha20, 12],
      ['xchacha20', wasmThreads.xchacha20, 24],
    ] as const) {
      const nonce = nLen === 12 ? nonce12 : nonce24;
      const st = ((fn as any)(key32, nonce, { counter: 0xfffffffd }).encrypt as any).create();
      st.update(new Uint8Array(128));
      const cloned = st.clone();
      throws(() => st.update(new Uint8Array(1)), /counter overflow/, `${name} stream overflow`);
      throws(() => cloned.update(new Uint8Array(1)), /counter overflow/, `${name} clone overflow`);
      st.destroy();
      cloned.destroy();
    }
  });

  should('StreamCipher.update() handles overlapping input/output and rejects cfb overlap', () => {
    const pt1 = pattern(8, 10);
    const pt2 = pattern(144, 11);
    const full = new Uint8Array(pt1.length + pt2.length);
    full.set(pt1, 0);
    full.set(pt2, pt1.length);
    const expCtr = nobleCtr(key16, nonce16).encrypt(full);
    const expCbc = nobleCbc(key16, nonce16).encrypt(full);
    const expCha = nobleChacha20(key32, nonce12, full);

    for (const [mk, exp] of [
      [() => wasmThreads.ctr(key16, nonce16), expCtr],
      [() => wasmThreads.cbc(key16, nonce16), expCbc],
      [() => wasmThreads.chacha20(key32, nonce12), expCha],
    ] as const) {
      for (const shift of [0, 8, -8, 16]) {
        const st = (mk().encrypt as any).create();
        const o1 = new Uint8Array(st.update(pt1));
        const shared = new Uint8Array(pt2.length + 64);
        const inOff = 24;
        const outOff = inOff + shift;
        shared.set(pt2, inOff);
        const o2 = new Uint8Array(
          st.update(
            shared.subarray(inOff, inOff + pt2.length),
            shared.subarray(outOff, outOff + pt1.length + pt2.length)
          )
        );
        const fin = st.finish();
        const got = new Uint8Array(o1.length + o2.length + fin.data.length);
        got.set(o1, 0);
        got.set(o2, o1.length);
        got.set(fin.data, o1.length + o2.length);
        eql(got, exp);
      }
    }

    const cfbSt = (wasmThreads.cfb(key16, nonce16).encrypt as any).create();
    const shared = new Uint8Array(64);
    throws(() => cfbSt.update(shared.subarray(0, 48), shared.subarray(16, 64)), /overlap/);
    cfbSt.destroy();
  });

  should('StreamCipher.finish() rejects crafted 1-byte non-block-aligned PKCS#7 ciphertext', () => {
    let crafted = -1;
    for (let b = 0; b < 256; b++) {
      const blk = new Uint8Array(16);
      blk[0] = b;
      const dec = createDecipheriv('aes-128-ecb', key16, null);
      dec.setAutoPadding(false);
      if (dec.update(blk)[15] === 0x01) {
        crafted = b;
        break;
      }
    }
    ok(crafted >= 0);
    const st = (wasm.ecb(key16).decrypt as any).create();
    st.update(new Uint8Array([crafted]));
    throws(() => st.finish(), /multiple of 16/);
  });

  should('hashes and ciphers ignore inherited prototype options', () => {
    const msg = new Uint8Array(16).fill(0x42);
    const expEcb = nobleEcb(key16).encrypt(msg);
    const expCbc = nobleCbc(key16, nonce16).encrypt(msg);
    const expCha = nobleChacha20(key32, nonce12, msg, undefined, 0);
    const expB3 = nobleBlake3(msg);

    for (const target of [wasm, wasmThreads]) {
      eql((target.ecb as any)(key16, Object.create({ disablePadding: true })).encrypt(msg), expEcb);
      eql(
        (target.cbc as any)(key16, nonce16, Object.create({ disablePadding: true })).encrypt(msg),
        expCbc
      );
      eql(
        (target.chacha20 as any)(key32, nonce12, Object.create({ counter: 5 })).encrypt(msg),
        expCha
      );
      eql((target.blake3 as any)(msg, Object.create({ key: key32 })), expB3);
      eql((target.blake3 as any)(msg, Object.create({ context: new Uint8Array([1, 2]) })), expB3);

      const inhOut = new Uint8Array(32).fill(0xee);
      target.sha256(msg, Object.create({ out: inhOut, outPos: 0 }));
      eql(inhOut, new Uint8Array(32).fill(0xee));
      target.sha256.parallel([msg], Object.create({ out: inhOut }));
      eql(inhOut, new Uint8Array(32).fill(0xee));
    }
  });
});

startTests(import.meta.url);
