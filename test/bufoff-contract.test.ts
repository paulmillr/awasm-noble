import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql } from 'node:assert';
import { Definitions as CipherDefinitions } from '../src/ciphers.ts';
import { EMPTY_HASH_OPTS } from '../src/hashes-abstract.ts';
import { Definitions as HashDefinitions } from '../src/hashes.ts';
import * as wasm from '../src/targets/wasm/index.ts';
import * as wasm_threads from '../src/targets/wasm_threads/index.ts';
import { WP } from '../src/workers.ts';

const POISON = 0xa5;

function makeBytes(len: number, seed: number): Uint8Array {
  const out = new Uint8Array(len);
  let x = (seed | 1) >>> 0;
  for (let i = 0; i < len; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    out[i] = x & 0xff;
  }
  return out;
}

function assertFilled(view: Uint8Array, expected: number, label: string): void {
  for (let i = 0; i < view.length; i++) {
    if (view[i] !== expected) {
      throw new Error(
        `${label}: expected 0x${expected.toString(16)} at offset ${i}, got 0x${view[i].toString(16)}`
      );
    }
  }
}

const HASH_FAMILIES = [
  'sha256',
  'sha512',
  'sha3_256',
  'sha3_512',
  'blake2b',
  'blake2s',
  'blake3',
  'sha1',
  'ripemd160',
  'md5',
] as const;

const SPLIT_CIPHERS = [
  { name: 'chacha20', keyLen: 32, nonceLen: 12, hasDecryptStart: true },
  { name: 'chacha20poly1305', keyLen: 32, nonceLen: 12, hasDecryptStart: false },
  { name: 'ecb', keyLen: 32, nonceLen: 0, hasDecryptStart: true },
  { name: 'ctr', keyLen: 32, nonceLen: 16, hasDecryptStart: true },
  { name: 'gcm', keyLen: 32, nonceLen: 12, hasDecryptStart: false },
] as const;

describe('bufOff poison contract (wasm_threads)', () => {
  if (process.env.NO_THREADS) return;

  should('workers are online with zero pending installs', async () => {
    await WP.waitOnline();
    // Pre-install all hash and split-cipher modules onto workers before running contract tests.
    const tiny = [new Uint8Array(16)];
    for (const name of HASH_FAMILIES) (wasm_threads as any)[name].parallel(tiny);
    for (const c of SPLIT_CIPHERS) {
      const k = makeBytes(c.keyLen, 1);
      const n = c.nonceLen ? makeBytes(c.nonceLen, 2) : undefined;
      const ctx = n ? (wasm_threads as any)[c.name](k, n) : (wasm_threads as any)[c.name](k);
      ctx.encrypt(new Uint8Array(32));
    }
    await WP.waitOnline();
    if (
      WP.online() === 0 &&
      typeof navigator !== 'undefined' &&
      navigator.hardwareConcurrency > 1
    ) {
      throw new Error('expected at least one online worker in wasm_threads pool');
    }
  });

  for (const name of HASH_FAMILIES) {
    should(`hash ${name}: processBlocks & processBlocks_start honor non-zero bufOff`, async () => {
      const { mod: modName, def } = HashDefinitions[name];
      const mod: any = (await import(`../src/targets/wasm_threads/${modName}.js`)).default({}, WP);
      await WP.waitOnline();
      const BUFFER: Uint8Array = mod.segments.buffer;
      const STATE_CHUNKS: ReadonlyArray<Uint8Array> = mod.segments.state_chunks;
      const { blockLen, outputLen, suffix = 0 } = def;
      const outBlockLen = def.outputBlockLen ?? outputLen;
      const refHash = (wasm as any)[name];

      // Cover 1 (single), 2 & 3 (blake3 tailSeq), 4 (SIMD group), 5 (SIMD + tail), 8, 16 (multi-worker).
      const counts = [1, 2, 3, 4, 5, 8, 16];
      const testBlocks = name === 'blake3' ? 64 : 20; // >= 4 full 1 KiB chunks for blake3

      for (const mode of ['processBlocks', 'processBlocks_start'] as const) {
        for (const count of counts) {
          const maxBlocks = Math.floor(BUFFER.length / (blockLen * count));
          const maxOutBlocks = Math.floor(BUFFER.length / (outBlockLen * count));
          const halfMax = maxBlocks >> 1;
          const bufOff = halfMax;
          const headBytes = testBlocks * blockLen;
          const tailBytes = blockLen + 7; // partial final block
          const fullMsgs = Array.from({ length: count }, (_, lane) =>
            makeBytes(headBytes + tailBytes, 0x1000 + lane * 97 + count * 13)
          );
          const expected = fullMsgs.map((m) => refHash(m));

          try {
            mod.reset(0, count, 0, outBlockLen, maxOutBlocks);
            // Initialize lane 0, then clone state to lanes 1..count-1.
            def.init?.(0, maxBlocks, mod, refHash, EMPTY_HASH_OPTS as any, true);
            for (let j = 1; j < count; j++) {
              STATE_CHUNKS[j].set(STATE_CHUNKS[0]);
            }

            // Poison Half 0 in every lane with 0xA5 and place real input in Half 1 (bufOff = halfMax).
            const poisonSpan = Math.min(headBytes + blockLen * 2, halfMax * blockLen);
            for (let j = 0; j < count; j++) {
              const laneBase = j * maxBlocks * blockLen;
              BUFFER.fill(POISON, laneBase, laneBase + poisonSpan);
              BUFFER.set(fullMsgs[j].subarray(0, headBytes), laneBase + bufOff * blockLen);
            }

            if (mode === 'processBlocks') {
              mod.processBlocks(0, count, testBlocks, maxBlocks, blockLen, 0, 0, 0, bufOff);
            } else {
              const mask = mod.processBlocks_start(
                0,
                count,
                testBlocks,
                maxBlocks,
                blockLen,
                0,
                0,
                0,
                bufOff
              );
              if (mask) mod._worker_join(mask);
            }

            // 1. Half 0 poison must remain completely untouched in every lane.
            // 2. Half 1 processed input must have been read and zeroized by readMSG.
            for (let j = 0; j < count; j++) {
              const laneBase = j * maxBlocks * blockLen;
              assertFilled(
                BUFFER.subarray(laneBase, laneBase + poisonSpan),
                POISON,
                `${name}/${mode}/c=${count}/lane=${j} Half-0 poison`
              );
              assertFilled(
                BUFFER.subarray(
                  laneBase + bufOff * blockLen,
                  laneBase + bufOff * blockLen + headBytes
                ),
                0,
                `${name}/${mode}/c=${count}/lane=${j} Half-1 zeroized`
              );
            }

            // Finalize with the tail in Half 0 (bufOff = 0) and verify digests match reference.
            const tailBlocks0 = Math.ceil(tailBytes / blockLen);
            const left = tailBlocks0 * blockLen - tailBytes;
            for (let j = 0; j < count; j++) {
              const laneBase = j * maxBlocks * blockLen;
              BUFFER.fill(0, laneBase, laneBase + poisonSpan);
              BUFFER.set(fullMsgs[j].subarray(headBytes), laneBase);
            }
            const padBlocks = mod.padding(0, tailBytes, maxBlocks, left, blockLen, suffix);
            for (let j = 1; j < count; j++) {
              const pb = mod.padding(j, tailBytes, maxBlocks, left, blockLen, suffix);
              eql(pb, padBlocks, `${name}/${mode}/c=${count}: padBlocks mismatch`);
            }
            mod.processBlocks(
              0,
              count,
              tailBlocks0 + padBlocks,
              maxBlocks,
              blockLen,
              1,
              left,
              padBlocks,
              0
            );
            const outputBlocks = Math.ceil(outputLen / outBlockLen);
            mod.processOutBlocks(0, count, outputBlocks, maxOutBlocks, outBlockLen, 1);

            for (let j = 0; j < count; j++) {
              const outOff = j * maxOutBlocks * outBlockLen;
              const got = BUFFER.slice(outOff, outOff + outputLen);
              eql(got, expected[j], `${name}/${mode}/c=${count}/lane=${j} digest mismatch`);
            }
          } finally {
            mod.reset(0, count, BUFFER.length / count, outBlockLen, maxOutBlocks);
            BUFFER.fill(0);
          }
        }
      }
    });
  }

  for (const spec of SPLIT_CIPHERS) {
    should(
      `cipher ${spec.name}: encryptBlocksStart/decryptBlocksStart honor non-zero bufOff`,
      async () => {
        const { mod: modName, def } = CipherDefinitions[spec.name];
        const mod: any = (await import(`../src/targets/wasm_threads/${modName}.js`)).default(
          {},
          WP
        );
        await WP.waitOnline();
        const BUFFER: Uint8Array = mod.segments.buffer;
        const { blockLen } = def;
        const maxBlocks = Math.floor(BUFFER.length / blockLen);
        const halfBlocks =
          Math.min(maxBlocks >> 1, Math.floor((2.5 * 1024 * 1024) / blockLen)) & ~3;
        const blocks = 128; // enough blocks to exercise SIMD + threads
        const byteLen = blocks * blockLen;
        const key = makeBytes(spec.keyLen, 0x2001);
        const nonce = spec.nonceLen ? makeBytes(spec.nonceLen, 0x2002) : undefined;
        const aad = def.withAAD ? makeBytes(37, 0x2003) : undefined;
        const pt = makeBytes(byteLen, 0x2004);

        const runAt = (dir: 'encrypt' | 'decrypt', bufOff: number, poisonHalf0: boolean) => {
          try {
            mod.reset(BUFFER.length);
            const args = nonce ? (aad ? [nonce, aad] : [nonce]) : [];
            (def.init as any)(mod, dir, key, ...args);
            const offBytes = bufOff * blockLen;
            const poisonSpan = Math.min(byteLen + blockLen * 4, offBytes);
            if (poisonHalf0 && poisonSpan > 0) BUFFER.fill(POISON, 0, poisonSpan);
            BUFFER.set(pt, offBytes);

            const startFn = dir === 'encrypt' ? mod.encryptBlocksStart : mod.decryptBlocksStart;
            const joinFn = dir === 'encrypt' ? mod.encryptBlocksJoin : mod.decryptBlocksJoin;
            const mask = startFn(bufOff, blocks);
            joinFn(mask, bufOff, blocks, 1, 0);

            if (poisonHalf0 && poisonSpan > 0) {
              assertFilled(
                BUFFER.subarray(0, poisonSpan),
                POISON,
                `${spec.name}/${dir} Half-0 poison`
              );
            }
            const out = BUFFER.slice(offBytes, offBytes + byteLen);
            const tag = def.getTag ? def.getTag(mod).slice() : undefined;
            return { out, tag };
          } finally {
            mod.reset(BUFFER.length);
            BUFFER.fill(0);
          }
        };

        const encRef = runAt('encrypt', 0, false);
        const encOff = runAt('encrypt', halfBlocks, true);
        eql(encOff.out, encRef.out, `${spec.name} encrypt output mismatch at bufOff=${halfBlocks}`);
        if (encRef.tag) {
          eql(encOff.tag, encRef.tag, `${spec.name} encrypt tag mismatch at bufOff=${halfBlocks}`);
        }

        if (spec.hasDecryptStart) {
          const decRef = runAt('decrypt', 0, false);
          const decOff = runAt('decrypt', halfBlocks, true);
          eql(
            decOff.out,
            decRef.out,
            `${spec.name} decrypt output mismatch at bufOff=${halfBlocks}`
          );
        }
      }
    );
  }
});

should.runWhen(import.meta.url);
