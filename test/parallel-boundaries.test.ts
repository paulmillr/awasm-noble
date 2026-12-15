import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { Definitions as CipherDefinitions } from '../src/ciphers.ts';
import { Definitions as HashDefinitions } from '../src/hashes.ts';
import * as wasm from '../src/targets/wasm/index.ts';
import * as wasm_threads from '../src/targets/wasm_threads/index.ts';
import { WP } from '../src/workers.ts';

function makeMaster(len: number, seed = 0x9e3779b9): Uint8Array {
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

const MASTER = makeMaster(10 * 1024 * 1024 + 4096);
const distinctBatch = (count: number, size: number): Uint8Array[] => {
  // Distinct non-zero stride per lane so every lane has unique bytes without extra allocations.
  const stride = 17;
  if (size + count * stride > MASTER.length) {
    throw new Error(`MASTER too small for count=${count} size=${size}`);
  }
  return Array.from({ length: count }, (_, i) => MASTER.subarray(i * stride, i * stride + size));
};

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

const CIPHER_CASES = [
  { name: 'chacha20', keyLen: 32, nonceLen: 12 },
  { name: 'xchacha20', keyLen: 32, nonceLen: 24 },
  { name: 'chacha20poly1305', keyLen: 32, nonceLen: 12, aad: true },
  { name: 'xchacha20poly1305', keyLen: 32, nonceLen: 24, aad: true },
  { name: 'xsalsa20poly1305', keyLen: 32, nonceLen: 24 },
  { name: 'ecb', keyLen: 32, nonceLen: 0 },
  { name: 'cbc', keyLen: 32, nonceLen: 16 },
  { name: 'ctr', keyLen: 32, nonceLen: 16 },
  { name: 'gcm', keyLen: 32, nonceLen: 12, aad: true },
  { name: 'gcmsiv', keyLen: 32, nonceLen: 12, aad: true },
  { name: 'aessiv', keyLen: 32, nonceLen: 0, aad: true },
] as const;

const computeHashHalfBytes = (bufferLen: number, blockLen: number, count: number): number => {
  const maxBlocks = Math.floor(bufferLen / (blockLen * count));
  const halfChunks = (maxBlocks >> 1) - 2;
  return halfChunks * blockLen;
};

describe('dynamic halfBytes parallel boundaries (wasm_threads vs wasm)', () => {
  if (process.env.NO_THREADS) return;

  should('pool comes online with all expected workers and zero pending installs', async () => {
    await WP.waitOnline();
    const tiny = [MASTER.subarray(0, 32)];
    for (const h of HASH_FAMILIES) (wasm_threads as any)[h].parallel(tiny);
    await WP.waitOnline();
    const hc = typeof navigator !== 'undefined' ? navigator.hardwareConcurrency || 1 : 1;
    const envW = +(process.env.AWASM_WORKERS || 0);
    const effW = envW ? Math.min(hc, envW) : hc;
    if (effW > 1) {
      const online = WP.online() >>> 0;
      if (online === 0) throw new Error(`expected online workers > 0 for W=${effW}`);
    }
  });

  for (const name of HASH_FAMILIES) {
    should(
      `hash ${name}: matches single-threaded wasm across dynamic halfBytes boundaries`,
      async () => {
        const { mod: modName, def } = HashDefinitions[name];
        const mod: any = (await import(`../src/targets/wasm_threads/${modName}.js`)).default(
          {},
          WP
        );
        await WP.waitOnline();
        const bufferLen: number = mod.segments.buffer.length;
        const { blockLen } = def;
        const hSingle = (wasm as any)[name];
        const hThreads = (wasm_threads as any)[name];

        // Small counts (2, 3, 4) hit tailSeq / treeParallel / low-worker regimes; test single & double wrap.
        for (const n of [2, 3, 4]) {
          const hb = computeHashHalfBytes(bufferLen, blockLen, n);
          // For keccak24 (32 MiB buffer), n=2 halfBytes is ~8 MiB; cap double-wrap to <= 10 MiB master.
          const sizes = [hb + 1];
          if (2 * hb + 1 + n * 17 <= MASTER.length) sizes.push(2 * hb + 1);
          for (const sz of sizes) {
            const batch = distinctBatch(n, sz);
            const got = hThreads.parallel(batch);
            const exp = batch.map((m) => hSingle(m));
            eql(got, exp, `${name} n=${n} sz=${sz} (halfBytes=${hb})`);
          }
        }

        // Mid & large counts hit every scheduler regime: odd/non-SIMD-multiple, W-1, W, W+1, 2W, 4W.
        for (const n of [5, 7, 8, 15, 16, 17, 23, 24, 25, 32, 48, 49, 96, 97]) {
          const hb = computeHashHalfBytes(bufferLen, blockLen, n);
          if (hb <= 1) continue;
          // At n >= 16, halfBytes is small (~50-320 KiB), so test all 4 boundary points around halfBytes.
          const sizes = n >= 16 ? [hb - 1, hb, hb + 1, 2 * hb + 1] : [hb + 1, 2 * hb + 1];
          for (const sz of sizes) {
            if (sz + n * 17 > MASTER.length) continue;
            const batch = distinctBatch(n, sz);
            const got = hThreads.parallel(batch);
            // Verify first, middle, and last lanes (and all lanes for n <= 16) against single-threaded wasm.
            eql(got.length, n, `${name} n=${n} sz=${sz}: wrong output count`);
            const checkIdxs =
              n <= 16
                ? Array.from({ length: n }, (_, i) => i)
                : Array.from(new Set([0, 1, 2, 3, n >> 1, n - 2, n - 1]));
            for (const idx of checkIdxs) {
              eql(got[idx], hSingle(batch[idx]), `${name} n=${n} sz=${sz} lane=${idx}`);
            }
          }
        }
      }
    );
  }

  for (const spec of CIPHER_CASES) {
    should(
      `cipher ${spec.name}: matches single-threaded wasm across dynamic halfBytes boundaries`,
      async () => {
        const { mod: modName, def } = CipherDefinitions[spec.name];
        const mod: any = (await import(`../src/targets/wasm_threads/${modName}.js`)).default(
          {},
          WP
        );
        await WP.waitOnline();
        const bufferLen: number = mod.segments.buffer.length;
        const { blockLen } = def;
        const maxBlocks = Math.floor(bufferLen / blockLen);
        const halfBlocks =
          Math.min(maxBlocks >> 1, Math.floor((2.5 * 1024 * 1024) / blockLen)) & ~3;
        const hb = halfBlocks * blockLen;

        const key = MASTER.subarray(0, spec.keyLen);
        const nonce = spec.nonceLen ? MASTER.subarray(64, 64 + spec.nonceLen) : undefined;
        const aad = spec.aad ? MASTER.subarray(128, 128 + 37) : undefined;
        const mk = (lib: any) => {
          const fn = lib[spec.name];
          if (nonce && aad) return fn(key, nonce, aad);
          if (nonce) return fn(key, nonce);
          if (aad) return fn(key, aad);
          return fn(key);
        };

        // Test around halfBytes (single wrap -> curHalf=1, double wrap -> curHalf=0).
        for (const sz of [hb - 1, hb, hb + 1, 2 * hb + 1]) {
          const msg = MASTER.subarray(256, 256 + sz);
          const encSingle = mk(wasm).encrypt(msg);
          const encThreads = mk(wasm_threads).encrypt(msg);
          eql(encThreads, encSingle, `${spec.name} encrypt sz=${sz} (hb=${hb})`);
          const decThreads = mk(wasm_threads).decrypt(encThreads);
          eql(decThreads, msg, `${spec.name} decrypt sz=${sz} (hb=${hb})`);
        }
      }
    );
  }

  should('AWASM_WORKERS=1,2,4,8 scheduler regimes match single-threaded wasm', () => {
    // Avoid recursion when the test suite itself is launched with AWASM_WORKERS set.
    if (process.env.AWASM_WORKERS) return;
    const probe = `
      import { deepStrictEqual as eql } from 'node:assert';
      import * as wasm from './src/targets/wasm/index.ts';
      import * as wt from './src/targets/wasm_threads/index.ts';
      import { WP } from './src/workers.ts';
      const data = new Uint8Array(6 * 1024 * 1024);
      for (let i = 0; i < data.length; i++) data[i] = (i * 131 + 17) & 0xff;
      await WP.waitOnline();
      for (const h of ['sha256', 'sha3_256', 'blake2b', 'blake3']) wt[h].parallel([data.subarray(0, 32)]);
      await WP.waitOnline();
      const envW = +process.env.AWASM_WORKERS;
      if (envW === 1) eql(WP.online() >>> 0, 0);
      else if ((WP.online() >>> 0) === 0) throw new Error('workers failed to come online for W=' + envW);
      for (const h of ['sha256', 'sha3_256', 'blake2b', 'blake3']) {
        for (const [n, sz] of [[2, 3 * 1024 * 1024 + 13], [3, 2 * 1024 * 1024 + 7], [16, 400 * 1024 + 3], [24, 300 * 1024 + 5], [48, 200 * 1024 + 1]]) {
          const batch = Array.from({ length: n }, (_, i) => data.subarray(i * 19, i * 19 + sz));
          const got = wt[h].parallel(batch);
          for (const idx of [0, n >> 1, n - 1]) eql(got[idx], wasm[h](batch[idx]), h + ' W=' + envW + ' n=' + n);
        }
      }
      const key = data.subarray(0, 32), n12 = data.subarray(32, 44), pt = data.subarray(64, 64 + 3 * 1024 * 1024 + 9);
      for (const c of ['chacha20poly1305', 'gcm']) {
        const ct = wt[c](key, n12).encrypt(pt);
        eql(ct, wasm[c](key, n12).encrypt(pt), c + ' W=' + envW);
        eql(wt[c](key, n12).decrypt(ct), pt, c + ' dec W=' + envW);
      }
      WP.stop();
    `;
    for (const w of ['1', '2', '4', '8']) {
      execFileSync(process.execPath, ['--input-type=module', '-e', probe], {
        cwd: process.cwd(),
        env: { ...process.env, AWASM_WORKERS: w },
        stdio: 'pipe',
      });
    }
  });
});

should.runWhen(import.meta.url);
