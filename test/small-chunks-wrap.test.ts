import { toWasm } from '@awasm/compiler/codegen.js';
import { exec } from '@awasm/compiler/js.js';
import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql } from 'node:assert';
import { mkHash } from '../src/hashes-abstract.ts';
import { Definitions as HashDefinitions } from '../src/hashes.ts';
import { GENERATORS, MODULES } from '../src/modules/index.ts';
import * as wasm from '../src/targets/wasm/index.ts';
import { WP } from '../src/workers.ts';

function makeData(len: number, seed = 0x1234567): Uint8Array {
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

const DATA = makeData(128 * 1024);
const SMALL_CHUNKS = 256; // 16 KiB buffer for 64B hashes -> multi-wrap in microseconds!

const CASES = [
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

describe('small-CHUNKS exhaustive multi-wrap fuzz (wasm_threads)', () => {
  if (process.env.NO_THREADS) return;

  for (const name of CASES) {
    should(`${name} (chunks=${SMALL_CHUNKS}): multi-wrap parallel matches wasm`, async () => {
      const { mod: modKey, def } = HashDefinitions[name];
      const spec = MODULES[modKey];
      const modOpts = spec.opts ? { ...spec.opts, chunks: SMALL_CHUNKS } : { chunks: SMALL_CHUNKS };
      const compiled = toWasm(GENERATORS[spec.fn](spec.type as any, modOpts as any), {
        ...spec.compilerOpts,
        useThreads: true,
      });
      let modInst: any;
      const smallHash = mkHash(
        () => (modInst = exec(compiled, {}, WP)),
        // For blake3, also force double-buffered path (treeParallel: false) to exercise bufOff on n=2,3.
        name === 'blake3' ? ({ ...def, treeParallel: false } as any) : (def as any),
        'wasm_threads'
      );
      const refHash = (wasm as any)[name];

      // Trigger lazyInit + install on all workers, then wait for zero pending installs.
      await WP.waitOnline();
      smallHash.parallel([DATA.subarray(0, 16)]);
      await WP.waitOnline();

      const bufferLen: number = modInst.segments.buffer.length;
      const { blockLen } = def;

      for (const n of [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 24, 32]) {
        const maxBlocks = Math.floor(bufferLen / (blockLen * n));
        const halfMax = maxBlocks >> 1;
        const halfChunks = halfMax - 2;
        if (halfChunks < 1) continue;
        const hb = halfChunks * blockLen;
        const sizes = Array.from(
          new Set(
            [
              0,
              1,
              blockLen - 1,
              blockLen,
              blockLen + 1,
              hb - 1,
              hb,
              hb + 1,
              2 * hb - 1,
              2 * hb,
              2 * hb + 1,
              3 * hb + 17,
              4 * hb + 3,
            ].filter((s) => s >= 0 && s + n * 13 <= DATA.length)
          )
        );
        for (const sz of sizes) {
          const batch = Array.from({ length: n }, (_, i) => DATA.subarray(i * 13, i * 13 + sz));
          const got = smallHash.parallel(batch);
          eql(got.length, n, `${name} n=${n} sz=${sz}: len`);
          for (let i = 0; i < n; i++) {
            eql(got[i], refHash(batch[i]), `${name} n=${n} sz=${sz} lane=${i}`);
          }
        }
      }

      // Also verify keyed & XOF multi-wrap on blake2s/blake2b/blake3/sha3_256.
      if (name === 'blake2s' || name === 'blake2b' || name === 'blake3') {
        const key = DATA.subarray(0, 32);
        const batch = Array.from({ length: 3 }, (_, i) =>
          DATA.subarray(64 + i * 19, 64 + i * 19 + 20000)
        );
        const opts = name === 'blake3' ? { key, dkLen: 77 } : { key, dkLen: 20 };
        const got = (smallHash.parallel as any)(batch, opts);
        const exp = batch.map((m) => refHash(m, opts));
        eql(got, exp, `${name} keyed multi-wrap`);
      }
    });
  }
});

should.runWhen(import.meta.url);
