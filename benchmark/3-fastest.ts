import { deepStrictEqual as eql } from 'node:assert';
import * as wasm_threads from '../src/targets/wasm_threads/index.ts';
import { WP } from '../src/workers.ts';

let SEED = 0x9e3779b9;
function rbuf(n: number) {
  // Sequential buffers can bias AES table/cache access patterns.
  // Use deterministic pseudo-random data for fairer cross-library comparisons.
  const out = new Uint8Array(n);
  let x = SEED >>> 0;
  for (let i = 0; i < n; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    out[i] = x & 0xff;
  }
  SEED = x >>> 0;
  return out;
}

const BUFFERS = {
  '32b': rbuf(32),
  '64b': rbuf(64),
  '1kb': rbuf(1024),
  '64kb': rbuf(1024 * 64),
  '1mb': rbuf(1024 * 1024),
  '10mb': rbuf(1024 * 1024 * 10),
  '100mb': rbuf(1024 * 1024 * 100),
};
const CHUNKS_ = [1, 2, 4, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 128];
const now = () => process.hrtime.bigint();
const SECOND = 10 ** 9;

function measureMedianNs(fn: () => unknown, minMs: number, maxRuns: number): number {
  fn(); // warm up JIT / caches / workers
  const times: number[] = [];
  const t0 = now();
  const limitNs = BigInt(minMs) * 1_000_000n;
  for (let i = 0; i < maxRuns; i++) {
    const start = now();
    fn();
    times.push(Number(now() - start));
    if (i >= 2 && now() - t0 >= limitNs) break;
  }
  times.sort((a, b) => a - b);
  return times[times.length >> 1];
}

async function main_threads() {
  const libs = wasm_threads;
  const hashes = [
    'sha256',
    'sha512',
    'sha3_256',
    'sha3_512',
    'turboshake128',
    'kt128',
    'blake2b',
    'blake2s',
    'blake3',
    'sha1',
    'ripemd160',
  ] as const;

  await WP.waitOnline();
  // Pre-install all hash modules onto every worker before measuring.
  const tiny = [BUFFERS['32b']];
  for (const hashName of hashes) libs[hashName].parallel(tiny);
  await WP.waitOnline();

  let res: Uint8Array[] | undefined;
  for (const hashName of hashes) {
    const hash = libs[hashName];
    for (const [bufName, data] of Object.entries(BUFFERS)) {
      const mib = data.byteLength / (1024 * 1024);
      const minMs = bufName === '100mb' ? 0 : bufName === '10mb' ? 80 : 25;
      const maxRuns = bufName === '100mb' ? 3 : bufName === '10mb' ? 5 : 2000;
      const ref = hash(data);
      for (const chunk of CHUNKS_) {
        if (bufName === '100mb' && chunk > 16) continue;
        const input = Array(chunk).fill(data);
        const num = measureMedianNs(
          () => {
            res = hash.parallel(input);
          },
          minMs,
          maxRuns
        );
        // Verify correctness outside the timed loop (catches silent parallel/bufOff regressions).
        eql(res!.length, chunk, `${hashName} ${chunk}x ${bufName}: output length`);
        eql(res![0], ref, `${hashName} ${chunk}x ${bufName}: lane 0 mismatch`);
        eql(res![chunk - 1], ref, `${hashName} ${chunk}x ${bufName}: last lane mismatch`);
        const perSec = Math.round((SECOND * mib * chunk) / num);
        console.log(`${perSec},${hashName},${chunk}x,${bufName}`);
      }
    }
  }
  if (!res) throw new Error('empty benchmark');
}

try {
  await main_threads();
} finally {
  WP.stop();
}
