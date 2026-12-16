/**
 * Compares pure-JS noble HEAD checkouts (@noble/hashes, @noble/ciphers, @noble/post-quantum)
 * against @awasm/noble (wasm + wasm_threads) across all exported algorithms.
 *
 * Environment overrides:
 *   NOBLE_HASHES_DIR  path to @noble/hashes checkout (default: ../noble/hashes)
 *   NOBLE_CIPHERS_DIR path to @noble/ciphers checkout (default: ../noble/ciphers)
 *   NOBLE_PQ_DIR      path to @noble/post-quantum checkout (default: ../noble/post-quantum)
 *   FILTER            comma-separated substring filter for sections/rows
 *
 * Usage:
 *   node benchmark/5-compare-js.ts > benchmark-results.txt
 */
import { benchmarkRun, formatDuration, perSecondNumber } from '@paulmillr/jsbt/benchmark.js';
import { deepStrictEqual as eql } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import os from 'node:os';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { hkdf as awasmHkdf } from '../src/hkdf.ts';
import { hmac as awasmHmac } from '../src/hmac.ts';
import { pbkdf2 as awasmPbkdf2 } from '../src/kdf.ts';
import { init as initSlhThreads } from '../src/slh-dsa-threads.ts';
import * as wasm from '../src/wasm.ts';
import * as wasm_threads from '../src/wasm_threads.ts';
import { WP } from '../src/workers.ts';

const ROOT = resolve(import.meta.dirname, '..');
const HASHES_DIR = resolve(process.env.NOBLE_HASHES_DIR || resolve(ROOT, '../noble/hashes'));
const CIPHERS_DIR = resolve(process.env.NOBLE_CIPHERS_DIR || resolve(ROOT, '../noble/ciphers'));
const PQ_DIR = resolve(process.env.NOBLE_PQ_DIR || resolve(ROOT, '../noble/post-quantum'));
const FILTER_TERMS = (process.env.FILTER || '')
  .split(',')
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);

function matchFilter(sectionName: string, rowName = ''): boolean {
  if (!FILTER_TERMS.length) return true;
  const hay = `${sectionName} ${rowName}`.toLowerCase();
  return FILTER_TERMS.some((t) => hay.includes(t));
}

function anyMatch(sectionName: string, names: readonly string[]): boolean {
  return !FILTER_TERMS.length || names.some((n) => matchFilter(sectionName, n));
}

function imp(dir: string, rel: string) {
  const full = resolve(dir, rel);
  if (!existsSync(full)) throw new Error(`Missing JS HEAD file: ${full}`);
  return import(pathToFileURL(full).href);
}

function gitInfo(dir: string): string {
  try {
    const rev = execFileSync('git', ['-C', dir, 'rev-parse', '--short', 'HEAD'], {
      encoding: 'utf8',
    }).trim();
    let branch = execFileSync('git', ['-C', dir, 'rev-parse', '--abbrev-ref', 'HEAD'], {
      encoding: 'utf8',
    }).trim();
    if (branch === 'HEAD') {
      const refs = execFileSync(
        'git',
        ['-C', dir, 'for-each-ref', '--points-at=HEAD', '--format=%(refname:short)'],
        {
          encoding: 'utf8',
        }
      )
        .trim()
        .split('\n')
        .filter(Boolean);
      branch = refs.find((r) => r === 'main') || refs[0] || 'HEAD';
    }
    const subj = execFileSync('git', ['-C', dir, 'log', '-n', '1', '--format=%s'], {
      encoding: 'utf8',
    }).trim();
    return `${branch}@${rev} (${subj})`;
  } catch {
    return dir;
  }
}

let SEED = 0x9e3779b9;
function rbuf(n: number): Uint8Array {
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

function seedBytes(label: string, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let h = wasm.sha256(new TextEncoder().encode(label));
  let off = 0;
  let ctr = 0;
  while (off < len) {
    if (off > 0) {
      const next = new Uint8Array(h.length + 1);
      next.set(h);
      next[h.length] = ++ctr & 0xff;
      h = wasm.sha256(next);
    }
    const take = Math.min(h.length, len - off);
    out.set(h.subarray(0, take), off);
    off += take;
  }
  return out;
}

const FAST_TIME = 400_000_000n; // 400ms (jsbt default)
const SLOW_TIME = 1_000_000_000n; // 1s for slow KDFs / SLH-DSA 's'

async function measureNs(fn: () => unknown, maxTime = FAST_TIME): Promise<number> {
  const res = await benchmarkRun(fn, maxTime, { batch: true });
  return Number(res.elapsed) / res.iterations;
}

async function measureBytesPerSec(
  fn: () => unknown,
  bytes: number,
  maxTime = FAST_TIME
): Promise<number> {
  const res = await benchmarkRun(fn, maxTime, { batch: true });
  return perSecondNumber(res, bytes);
}

function fmtTime(ns: number): string {
  return formatDuration(BigInt(Math.max(1, Math.round(ns))));
}

function fmtRate(bytesPerSec: number): string {
  const GiB = 1024 ** 3;
  const MiB = 1024 ** 2;
  const KiB = 1024;
  const fmtNum = (v: number) => (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2));
  if (bytesPerSec >= GiB) return `${fmtNum(bytesPerSec / GiB)} GiB/s`;
  if (bytesPerSec >= MiB) return `${fmtNum(bytesPerSec / MiB)} MiB/s`;
  if (bytesPerSec >= KiB) return `${fmtNum(bytesPerSec / KiB)} KiB/s`;
  return `${fmtNum(bytesPerSec)} B/s`;
}

function fmtSpeedup(ratio: number): string {
  if (!Number.isFinite(ratio) || ratio <= 0) return 'n/a';
  if (ratio >= 100) return `${Math.round(ratio)}x`;
  if (ratio >= 10) return `${ratio.toFixed(1)}x`;
  return `${ratio.toFixed(2)}x`;
}

function printTable(title: string, headers: string[], rows: string[][], rightAlignCols: number[]) {
  if (!rows.length) return;
  console.log(`\n## ${title}\n`);
  const all = [headers, ...rows];
  const widths = headers.map((_, i) => Math.max(...all.map((r) => r[i].length)));
  const fmtRow = (r: string[]) =>
    '| ' +
    r
      .map((cell, i) =>
        rightAlignCols.includes(i) ? cell.padStart(widths[i]) : cell.padEnd(widths[i])
      )
      .join(' | ') +
    ' |';
  const sep =
    '| ' +
    widths
      .map((w, i) =>
        rightAlignCols.includes(i) ? '-'.repeat(Math.max(1, w - 1)) + ':' : '-'.repeat(w)
      )
      .join(' | ') +
    ' |';
  console.log(fmtRow(headers));
  console.log(sep);
  for (const r of rows) console.log(fmtRow(r));
}

function progress(msg: string) {
  process.stderr.write(`[bench] ${msg}\n`);
}

async function main() {
  // Load pure-JS HEAD modules
  const [
    jsSha2,
    jsSha3,
    jsSha3Addons,
    jsBlake2,
    jsBlake3,
    jsLegacy,
    jsHmac,
    jsHkdf,
    jsPbkdf2,
    jsScrypt,
    jsArgon2,
    jsAes,
    jsChacha,
    jsSalsa,
    jsMlKem,
    jsMlDsa,
    jsSlhDsa,
    jsFalcon,
  ] = await Promise.all([
    imp(HASHES_DIR, 'src/sha2.ts'),
    imp(HASHES_DIR, 'src/sha3.ts'),
    imp(HASHES_DIR, 'src/sha3-addons.ts'),
    imp(HASHES_DIR, 'src/blake2.ts'),
    imp(HASHES_DIR, 'src/blake3.ts'),
    imp(HASHES_DIR, 'src/legacy.ts'),
    imp(HASHES_DIR, 'src/hmac.ts'),
    imp(HASHES_DIR, 'src/hkdf.ts'),
    imp(HASHES_DIR, 'src/pbkdf2.ts'),
    imp(HASHES_DIR, 'src/scrypt.ts'),
    imp(HASHES_DIR, 'src/argon2.ts'),
    imp(CIPHERS_DIR, 'src/aes.ts'),
    imp(CIPHERS_DIR, 'src/chacha.ts'),
    imp(CIPHERS_DIR, 'src/salsa.ts'),
    imp(PQ_DIR, 'src/ml-kem.ts'),
    imp(PQ_DIR, 'src/ml-dsa.ts'),
    imp(PQ_DIR, 'src/slh-dsa.ts'),
    imp(PQ_DIR, 'src/falcon.ts'),
  ]);

  const jsHashes: Record<string, (msg: Uint8Array) => Uint8Array> = {
    sha224: jsSha2.sha224,
    sha256: jsSha2.sha256,
    sha384: jsSha2.sha384,
    sha512: jsSha2.sha512,
    sha512_224: jsSha2.sha512_224,
    sha512_256: jsSha2.sha512_256,
    sha3_224: jsSha3.sha3_224,
    sha3_256: jsSha3.sha3_256,
    sha3_384: jsSha3.sha3_384,
    sha3_512: jsSha3.sha3_512,
    keccak_224: jsSha3.keccak_224,
    keccak_256: jsSha3.keccak_256,
    keccak_384: jsSha3.keccak_384,
    keccak_512: jsSha3.keccak_512,
    shake128: jsSha3.shake128,
    shake256: jsSha3.shake256,
    shake128_32: jsSha3.shake128_32,
    shake256_64: jsSha3.shake256_64,
    turboshake128: jsSha3Addons.turboshake128,
    turboshake256: jsSha3Addons.turboshake256,
    kt128: jsSha3Addons.kt128,
    kt256: jsSha3Addons.kt256,
    blake2s: jsBlake2.blake2s,
    blake2b: jsBlake2.blake2b,
    blake3: jsBlake3.blake3,
    sha1: jsLegacy.sha1,
    ripemd160: jsLegacy.ripemd160,
    md5: jsLegacy.md5,
  };

  const cpus = os.cpus();
  console.log('# @awasm/noble vs pure-JS noble HEAD Benchmarks');
  console.log('');
  console.log(`Date:                 ${new Date().toISOString()}`);
  console.log(`CPU:                  ${cpus[0]?.model || 'unknown'} (${cpus.length} threads)`);
  console.log(`OS / Arch:            ${os.platform()} ${os.release()} (${os.arch()})`);
  console.log(`Node:                 ${process.version}`);
  console.log(`@awasm/noble:         ${gitInfo(ROOT)}`);
  console.log(`@noble/hashes HEAD:   ${gitInfo(HASHES_DIR)}`);
  console.log(`@noble/ciphers HEAD:  ${gitInfo(CIPHERS_DIR)}`);
  console.log(`@noble/pq HEAD:       ${gitInfo(PQ_DIR)}`);
  console.log('');
  console.log(
    'Notes: Every algorithm output is cross-validated (JS HEAD == awasm) before timing. ' +
      'ML-DSA, Falcon, and SLH-DSA use fixed deterministic seeds and extraEntropy so rejection sampling paths are identical.'
  );

  // Shared deterministic buffers
  const buf32 = rbuf(32);
  const buf1mb = rbuf(1024 * 1024);
  const buf10mb = rbuf(10 * 1024 * 1024);
  const key32 = rbuf(32);
  const key64 = rbuf(64);
  const n12 = rbuf(12);
  const n16 = rbuf(16);
  const n24 = rbuf(24);
  const pass = rbuf(12);
  const salt = rbuf(14);
  const macKey = rbuf(32);
  const pqMsg = seedBytes('compare-pq-msg', 32);

  // Bring worker pool online for all threaded benchmarks
  await initSlhThreads();

  // Warm up hot paths & workers
  progress('warming up JIT and workers...');
  for (let i = 0; i < 50_000; i++) {
    jsHashes.sha256(buf32);
    wasm.sha256(buf32);
  }
  const parallelWarmChunks = Array(16).fill(buf1mb);
  for (let i = 0; i < 5; i++) wasm_threads.sha256.parallel(parallelWarmChunks);

  // ---------------------------------------------------------------------------
  // 1. Hashes (32B latency)
  // ---------------------------------------------------------------------------
  const HASH_NAMES = Object.keys(jsHashes);
  if (anyMatch('Hashes 32B', HASH_NAMES)) {
    progress('Hashes 32B...');
    const rows: string[][] = [];
    for (const name of HASH_NAMES) {
      if (!matchFilter('Hashes 32B', name)) continue;
      const jsFn = jsHashes[name];
      const wFn = (wasm as any)[name] as (m: Uint8Array) => Uint8Array;
      eql(wFn(buf32), jsFn(buf32), `hash 32B mismatch: ${name}`);
      const jsNs = await measureNs(() => jsFn(buf32));
      const wNs = await measureNs(() => wFn(buf32));
      rows.push([name, fmtTime(jsNs), fmtTime(wNs), fmtSpeedup(jsNs / wNs)]);
    }
    printTable('Hashes — 32B (latency)', ['algorithm', 'js', 'awasm', 'speedup'], rows, [1, 2, 3]);
  }

  // ---------------------------------------------------------------------------
  // 2. Hashes (1MB throughput)
  // ---------------------------------------------------------------------------
  if (anyMatch('Hashes 1MB', HASH_NAMES)) {
    progress('Hashes 1MB...');
    const rows: string[][] = [];
    for (const name of HASH_NAMES) {
      if (!matchFilter('Hashes 1MB', name)) continue;
      const jsFn = jsHashes[name];
      const wFn = (wasm as any)[name] as (m: Uint8Array) => Uint8Array;
      eql(wFn(buf1mb), jsFn(buf1mb), `hash 1MB mismatch: ${name}`);
      const jsBps = await measureBytesPerSec(() => jsFn(buf1mb), buf1mb.byteLength);
      const wBps = await measureBytesPerSec(() => wFn(buf1mb), buf1mb.byteLength);
      rows.push([name, fmtRate(jsBps), fmtRate(wBps), fmtSpeedup(wBps / jsBps)]);
    }
    printTable(
      'Hashes — 1MB (throughput)',
      ['algorithm', 'js', 'awasm', 'speedup'],
      rows,
      [1, 2, 3]
    );
  }

  // ---------------------------------------------------------------------------
  // 3. Hashes — Parallel (128x1MB & 1x100MB tree-parallel)
  // ---------------------------------------------------------------------------
  const PARALLEL_HASHES = [
    'sha256',
    'sha512',
    'sha3_256',
    'sha3_512',
    'turboshake128',
    'turboshake256',
    'kt128',
    'kt256',
    'blake2s',
    'blake2b',
    'blake3',
    'sha1',
    'ripemd160',
    'md5',
  ] as const;
  if (
    anyMatch('Hashes Parallel', [...PARALLEL_HASHES, 'blake3 100mb', 'kt128 100mb', 'kt256 100mb'])
  ) {
    progress('Hashes Parallel (128x1MB & 1x100MB)...');
    const CHUNKS = 128;
    const chunks = Array(CHUNKS).fill(buf1mb);
    const totalChunkBytes = CHUNKS * buf1mb.byteLength;

    const rows: string[][] = [];
    for (const name of PARALLEL_HASHES) {
      if (!matchFilter('Hashes Parallel', name)) continue;
      const jsFn = jsHashes[name];
      const wFn = (wasm as any)[name];
      const tFn = (wasm_threads as any)[name];
      const ref = jsFn(buf1mb);
      const gotW = wFn.parallel(chunks);
      const gotT = tFn.parallel(chunks);
      eql(gotW.length, CHUNKS, `${name} wasm.parallel length`);
      eql(gotT.length, CHUNKS, `${name} threads.parallel length`);
      eql(gotW[0], ref, `${name} wasm.parallel[0]`);
      eql(gotT[CHUNKS - 1], ref, `${name} threads.parallel[last]`);

      // JS single-threaded loop throughput equals single-buffer 1MB throughput * 128
      const jsBps = await measureBytesPerSec(() => jsFn(buf1mb), buf1mb.byteLength);
      const wBps = await measureBytesPerSec(() => wFn.parallel(chunks), totalChunkBytes, SLOW_TIME);
      const tBps = await measureBytesPerSec(() => tFn.parallel(chunks), totalChunkBytes, SLOW_TIME);
      rows.push([
        `${name} (128x1MB)`,
        fmtRate(jsBps),
        fmtRate(wBps),
        fmtRate(tBps),
        fmtSpeedup(wBps / jsBps),
        fmtSpeedup(tBps / jsBps),
      ]);
    }

    // Single-buffer tree-parallel hashes (blake3, kt128, kt256 on 100MB)
    const buf100mb = rbuf(100 * 1024 * 1024);
    for (const name of ['blake3', 'kt128', 'kt256'] as const) {
      if (!matchFilter('Hashes Parallel', `${name} 100mb`)) continue;
      const jsFn = jsHashes[name];
      const wFn = (wasm as any)[name];
      const tFn = (wasm_threads as any)[name];
      const ref = jsFn(buf100mb);
      eql(wFn(buf100mb), ref, `${name} 100MB wasm mismatch`);
      eql(tFn.parallel([buf100mb])[0], ref, `${name} 100MB threads mismatch`);

      const jsBps = await measureBytesPerSec(() => jsFn(buf100mb), buf100mb.byteLength, SLOW_TIME);
      const wBps = await measureBytesPerSec(() => wFn(buf100mb), buf100mb.byteLength, SLOW_TIME);
      const tBps = await measureBytesPerSec(
        () => tFn.parallel([buf100mb]),
        buf100mb.byteLength,
        SLOW_TIME
      );
      rows.push([
        `${name} (1x100MB)`,
        fmtRate(jsBps),
        fmtRate(wBps),
        fmtRate(tBps),
        fmtSpeedup(wBps / jsBps),
        fmtSpeedup(tBps / jsBps),
      ]);
    }

    printTable(
      'Hashes — Parallel (throughput)',
      ['algorithm', 'js', 'awasm', 'awasm_threads', 'wasm vs js', 'threads vs js'],
      rows,
      [1, 2, 3, 4, 5]
    );
  }

  // ---------------------------------------------------------------------------
  // 4. MAC & KDF
  // ---------------------------------------------------------------------------
  const KDF_NAMES = [
    'hmac(sha256, 32B)',
    'hmac(sha512, 32B)',
    'blake3(key, 32B)',
    'hkdf(sha256)',
    'blake3(context, 32B)',
    'pbkdf2(sha256, c: 2**18)',
    'pbkdf2(sha512, c: 2**18)',
    'scrypt(N: 2**19, r: 8, p: 1)',
    'argon2d(t: 1, m: 128MB, p: 1)',
    'argon2i(t: 1, m: 128MB, p: 1)',
    'argon2id(t: 1, m: 128MB, p: 1)',
  ];
  if (anyMatch('MAC KDF', KDF_NAMES)) {
    progress('MAC & KDF...');
    type KdfCase = {
      name: string;
      js: () => Uint8Array;
      awasm: () => Uint8Array;
      slow?: boolean;
    };
    const cases: KdfCase[] = [
      {
        name: 'hmac(sha256, 32B)',
        js: () => jsHmac.hmac(jsSha2.sha256, macKey, buf32),
        awasm: () => awasmHmac(wasm.sha256, macKey, buf32),
      },
      {
        name: 'hmac(sha512, 32B)',
        js: () => jsHmac.hmac(jsSha2.sha512, macKey, buf32),
        awasm: () => awasmHmac(wasm.sha512, macKey, buf32),
      },
      {
        name: 'blake3(key, 32B)',
        js: () => jsBlake3.blake3(buf32, { key: macKey }),
        awasm: () => wasm.blake3(buf32, { key: macKey }),
      },
      {
        name: 'hkdf(sha256)',
        js: () => jsHkdf.hkdf(jsSha2.sha256, pass, salt, buf32, 32),
        awasm: () => awasmHkdf(wasm.sha256, pass, salt, buf32, 32),
      },
      {
        name: 'blake3(context, 32B)',
        js: () => jsBlake3.blake3(buf32, { context: macKey }),
        awasm: () => wasm.blake3(buf32, { context: macKey }),
      },
      {
        name: 'pbkdf2(sha256, c: 2**18)',
        js: () => jsPbkdf2.pbkdf2(jsSha2.sha256, pass, salt, { c: 2 ** 18, dkLen: 32 }),
        awasm: () => awasmPbkdf2(wasm.sha256)(pass, salt, { c: 2 ** 18, dkLen: 32 }),
        slow: true,
      },
      {
        name: 'pbkdf2(sha512, c: 2**18)',
        js: () => jsPbkdf2.pbkdf2(jsSha2.sha512, pass, salt, { c: 2 ** 18, dkLen: 32 }),
        awasm: () => awasmPbkdf2(wasm.sha512)(pass, salt, { c: 2 ** 18, dkLen: 32 }),
        slow: true,
      },
      {
        name: 'scrypt(N: 2**19, r: 8, p: 1)',
        js: () => jsScrypt.scrypt(pass, salt, { N: 2 ** 19, r: 8, p: 1, dkLen: 32 }),
        awasm: () => wasm.scrypt(pass, salt, { N: 2 ** 19, r: 8, p: 1, dkLen: 32 }),
        slow: true,
      },
      {
        name: 'argon2d(t: 1, m: 128MB, p: 1)',
        js: () => jsArgon2.argon2d(pass, salt, { t: 1, m: 128 * 1024, p: 1, dkLen: 32 }),
        awasm: () => wasm.argon2d(pass, salt, { t: 1, m: 128 * 1024, p: 1, dkLen: 32 }),
        slow: true,
      },
      {
        name: 'argon2i(t: 1, m: 128MB, p: 1)',
        js: () => jsArgon2.argon2i(pass, salt, { t: 1, m: 128 * 1024, p: 1, dkLen: 32 }),
        awasm: () => wasm.argon2i(pass, salt, { t: 1, m: 128 * 1024, p: 1, dkLen: 32 }),
        slow: true,
      },
      {
        name: 'argon2id(t: 1, m: 128MB, p: 1)',
        js: () => jsArgon2.argon2id(pass, salt, { t: 1, m: 128 * 1024, p: 1, dkLen: 32 }),
        awasm: () => wasm.argon2id(pass, salt, { t: 1, m: 128 * 1024, p: 1, dkLen: 32 }),
        slow: true,
      },
    ];
    const rows: string[][] = [];
    for (const c of cases) {
      if (!matchFilter('MAC KDF', c.name)) continue;
      progress(`  ${c.name}`);
      eql(c.awasm(), c.js(), `MAC/KDF mismatch: ${c.name}`);
      const maxTime = c.slow ? SLOW_TIME : FAST_TIME;
      const jsNs = await measureNs(c.js, maxTime);
      const wNs = await measureNs(c.awasm, maxTime);
      rows.push([c.name, fmtTime(jsNs), fmtTime(wNs), fmtSpeedup(jsNs / wNs)]);
    }
    printTable('MAC & KDF (latency)', ['algorithm', 'js', 'awasm', 'speedup'], rows, [1, 2, 3]);
  }

  // ---------------------------------------------------------------------------
  // 5 & 6. Ciphers (32B latency & 10MB throughput)
  // ---------------------------------------------------------------------------
  type CipherCase = {
    name: string;
    js?: (data: Uint8Array) => Uint8Array;
    awasm: (data: Uint8Array) => Uint8Array;
    threads: (data: Uint8Array) => Uint8Array;
  };
  const CIPHER_CASES: CipherCase[] = [
    {
      name: 'chacha20poly1305',
      js: (d) => jsChacha.chacha20poly1305(key32, n12).encrypt(d),
      awasm: (d) => wasm.chacha20poly1305(key32, n12).encrypt(d),
      threads: (d) => wasm_threads.chacha20poly1305(key32, n12).encrypt(d),
    },
    {
      name: 'xchacha20poly1305',
      js: (d) => jsChacha.xchacha20poly1305(key32, n24).encrypt(d),
      awasm: (d) => wasm.xchacha20poly1305(key32, n24).encrypt(d),
      threads: (d) => wasm_threads.xchacha20poly1305(key32, n24).encrypt(d),
    },
    {
      name: 'xsalsa20poly1305',
      js: (d) => jsSalsa.xsalsa20poly1305(key32, n24).encrypt(d),
      awasm: (d) => wasm.xsalsa20poly1305(key32, n24).encrypt(d),
      threads: (d) => wasm_threads.xsalsa20poly1305(key32, n24).encrypt(d),
    },
    {
      name: 'aes-gcm-256',
      js: (d) => jsAes.gcm(key32, n12).encrypt(d),
      awasm: (d) => wasm.gcm(key32, n12).encrypt(d),
      threads: (d) => wasm_threads.gcm(key32, n12).encrypt(d),
    },
    {
      name: 'aes-gcm-siv-256',
      js: (d) => jsAes.gcmsiv(key32, n12).encrypt(d),
      awasm: (d) => wasm.gcmsiv(key32, n12).encrypt(d),
      threads: (d) => wasm_threads.gcmsiv(key32, n12).encrypt(d),
    },
    {
      name: 'aes-siv-256',
      js: (d) => jsAes.aessiv(key32, n12, n16, n24).encrypt(d),
      awasm: (d) => wasm.aessiv(key32, n12, n16, n24).encrypt(d),
      threads: (d) => wasm_threads.aessiv(key32, n12, n16, n24).encrypt(d),
    },
    {
      name: 'aes-siv-512',
      js: (d) => jsAes.aessiv(key64, n12, n16, n24).encrypt(d),
      awasm: (d) => wasm.aessiv(key64, n12, n16, n24).encrypt(d),
      threads: (d) => wasm_threads.aessiv(key64, n12, n16, n24).encrypt(d),
    },
    {
      name: 'chacha20',
      js: (d) => jsChacha.chacha20(key32, n12, d),
      awasm: (d) => wasm.chacha20(key32, n12).encrypt(d),
      threads: (d) => wasm_threads.chacha20(key32, n12).encrypt(d),
    },
    {
      name: 'xchacha20',
      js: (d) => jsChacha.xchacha20(key32, n24, d),
      awasm: (d) => wasm.xchacha20(key32, n24).encrypt(d),
      threads: (d) => wasm_threads.xchacha20(key32, n24).encrypt(d),
    },
    {
      name: 'aes-ecb-256',
      js: (d) => jsAes.ecb(key32).encrypt(d),
      awasm: (d) => wasm.ecb(key32).encrypt(d),
      threads: (d) => wasm_threads.ecb(key32).encrypt(d),
    },
    {
      name: 'aes-cbc-256',
      js: (d) => jsAes.cbc(key32, n16).encrypt(d),
      awasm: (d) => wasm.cbc(key32, n16).encrypt(d),
      threads: (d) => wasm_threads.cbc(key32, n16).encrypt(d),
    },
    {
      name: 'aes-ctr-256',
      js: (d) => jsAes.ctr(key32, n16).encrypt(d),
      awasm: (d) => wasm.ctr(key32, n16).encrypt(d),
      threads: (d) => wasm_threads.ctr(key32, n16).encrypt(d),
    },
    {
      name: 'aes-cfb-256',
      js: (d) => jsAes.cfb(key32, n16).encrypt(d),
      awasm: (d) => wasm.cfb(key32, n16).encrypt(d),
      threads: (d) => wasm_threads.cfb(key32, n16).encrypt(d),
    },
    {
      name: 'aes-ofb-256 (awasm-only)',
      awasm: (d) => wasm.ofb(key32, n16).encrypt(d),
      threads: (d) => wasm_threads.ofb(key32, n16).encrypt(d),
    },
  ];

  if (
    anyMatch(
      'Ciphers 32B',
      CIPHER_CASES.map((c) => c.name)
    )
  ) {
    progress('Ciphers 32B...');
    const rows: string[][] = [];
    for (const c of CIPHER_CASES) {
      if (!matchFilter('Ciphers 32B', c.name)) continue;
      if (c.js) eql(c.awasm(buf32), c.js(buf32), `cipher 32B mismatch: ${c.name}`);
      const wNs = await measureNs(() => c.awasm(buf32));
      if (c.js) {
        const jsNs = await measureNs(() => c.js!(buf32));
        rows.push([c.name, fmtTime(jsNs), fmtTime(wNs), fmtSpeedup(jsNs / wNs)]);
      } else {
        rows.push([c.name, 'n/a', fmtTime(wNs), 'n/a']);
      }
    }
    printTable('Ciphers — 32B (latency)', ['algorithm', 'js', 'awasm', 'speedup'], rows, [1, 2, 3]);
  }

  if (
    anyMatch(
      'Ciphers 10MB',
      CIPHER_CASES.map((c) => c.name)
    )
  ) {
    progress('Ciphers 10MB...');
    const rows: string[][] = [];
    for (const c of CIPHER_CASES) {
      if (!matchFilter('Ciphers 10MB', c.name)) continue;
      progress(`  ${c.name}`);
      const wOut = c.awasm(buf10mb);
      const tOut = c.threads(buf10mb);
      eql(tOut, wOut, `cipher 10MB threads mismatch: ${c.name}`);
      if (c.js) eql(wOut, c.js(buf10mb), `cipher 10MB js mismatch: ${c.name}`);
      const wBps = await measureBytesPerSec(() => c.awasm(buf10mb), buf10mb.byteLength);
      const tBps = await measureBytesPerSec(() => c.threads(buf10mb), buf10mb.byteLength);
      if (c.js) {
        const jsBps = await measureBytesPerSec(() => c.js!(buf10mb), buf10mb.byteLength);
        rows.push([
          c.name,
          fmtRate(jsBps),
          fmtRate(wBps),
          fmtRate(tBps),
          fmtSpeedup(wBps / jsBps),
          fmtSpeedup(tBps / jsBps),
        ]);
      } else {
        rows.push([c.name, 'n/a', fmtRate(wBps), fmtRate(tBps), 'n/a', 'n/a']);
      }
    }
    printTable(
      'Ciphers — 10MB (throughput)',
      ['algorithm', 'js', 'awasm', 'awasm_threads', 'wasm vs js', 'threads vs js'],
      rows,
      [1, 2, 3, 4, 5]
    );
  }

  // ---------------------------------------------------------------------------
  // 7. ML-KEM (FIPS 203)
  // ---------------------------------------------------------------------------
  const MLKEM_NAMES = ['ml_kem512', 'ml_kem768', 'ml_kem1024'] as const;
  if (anyMatch('ML-KEM', MLKEM_NAMES)) {
    progress('ML-KEM...');
    const rows: string[][] = [];
    for (const name of MLKEM_NAMES) {
      if (!matchFilter('ML-KEM', name)) continue;
      progress(`  ${name}`);
      const jKem = jsMlKem[name];
      const wKem = wasm[name];
      const kgSeed = seedBytes(`${name}-kg`, 64);
      const encSeed = seedBytes(`${name}-enc`, 32);

      const jKeys = jKem.keygen(kgSeed);
      const wKeys = wKem.keygen(kgSeed);
      eql(wKeys.publicKey, jKeys.publicKey, `${name} pk mismatch`);
      eql(wKeys.secretKey, jKeys.secretKey, `${name} sk mismatch`);

      const jEnc = jKem.encapsulate(jKeys.publicKey, encSeed);
      const wEnc = wKem.encapsulate(wKeys.publicKey, encSeed);
      eql(wEnc.cipherText, jEnc.cipherText, `${name} ct mismatch`);
      eql(wEnc.sharedSecret, jEnc.sharedSecret, `${name} ss mismatch`);
      eql(wKem.decapsulate(wEnc.cipherText, wKeys.secretKey), jEnc.sharedSecret);
      eql(jKem.decapsulate(jEnc.cipherText, jKeys.secretKey), jEnc.sharedSecret);

      const jPrep = jKem.prepare(jKeys.publicKey);
      const wPrep = wKem.prepare(wKeys.publicKey);
      try {
        eql(wPrep.encapsulate(encSeed), jPrep.encapsulate(encSeed), `${name} prep enc mismatch`);
        eql(
          wPrep.decapsulate(wEnc.cipherText, wKeys.secretKey),
          jPrep.decapsulate(jEnc.cipherText, jKeys.secretKey),
          `${name} prep dec mismatch`
        );

        const ops: [string, () => unknown, () => unknown][] = [
          ['keygen', () => jKem.keygen(kgSeed), () => wKem.keygen(kgSeed)],
          [
            'encapsulate',
            () => jKem.encapsulate(jKeys.publicKey, encSeed),
            () => wKem.encapsulate(wKeys.publicKey, encSeed),
          ],
          [
            'decapsulate',
            () => jKem.decapsulate(jEnc.cipherText, jKeys.secretKey),
            () => wKem.decapsulate(wEnc.cipherText, wKeys.secretKey),
          ],
          [
            'prepare',
            () => {
              const p = jKem.prepare(jKeys.publicKey);
              p.clean();
            },
            () => {
              const p = wKem.prepare(wKeys.publicKey);
              p.clean();
            },
          ],
          [
            'encapsulate (prepared)',
            () => jPrep.encapsulate(encSeed),
            () => wPrep.encapsulate(encSeed),
          ],
          [
            'decapsulate (prepared)',
            () => jPrep.decapsulate(jEnc.cipherText, jKeys.secretKey),
            () => wPrep.decapsulate(wEnc.cipherText, wKeys.secretKey),
          ],
        ];
        for (const [op, jFn, wFn] of ops) {
          const jsNs = await measureNs(jFn);
          const wNs = await measureNs(wFn);
          rows.push([`${name} ${op}`, fmtTime(jsNs), fmtTime(wNs), fmtSpeedup(jsNs / wNs)]);
        }
      } finally {
        jPrep.clean();
        wPrep.clean();
      }
    }
    printTable('ML-KEM (FIPS 203)', ['algorithm', 'js', 'awasm', 'speedup'], rows, [1, 2, 3]);
  }

  // ---------------------------------------------------------------------------
  // 8. ML-DSA (FIPS 204)
  // ---------------------------------------------------------------------------
  const MLDSA_NAMES = ['ml_dsa44', 'ml_dsa65', 'ml_dsa87'] as const;
  if (anyMatch('ML-DSA', MLDSA_NAMES)) {
    progress('ML-DSA...');
    const rows: string[][] = [];
    for (const name of MLDSA_NAMES) {
      if (!matchFilter('ML-DSA', name)) continue;
      progress(`  ${name}`);
      const jDsa = jsMlDsa[name];
      const wDsa = wasm[name];
      const kgSeed = seedBytes(`${name}-kg`, 32);
      const extraEntropy = seedBytes(`${name}-sign`, 32);

      const jKeys = jDsa.keygen(kgSeed);
      const wKeys = wDsa.keygen(kgSeed);
      eql(wKeys.publicKey, jKeys.publicKey, `${name} pk mismatch`);
      eql(wKeys.secretKey, jKeys.secretKey, `${name} sk mismatch`);

      const jSig = jDsa.sign(pqMsg, jKeys.secretKey, { extraEntropy });
      const wSig = wDsa.sign(pqMsg, wKeys.secretKey, { extraEntropy });
      eql(wSig, jSig, `${name} sig mismatch`);
      eql(jDsa.verify(jSig, pqMsg, jKeys.publicKey), true);
      eql(wDsa.verify(wSig, pqMsg, wKeys.publicKey), true);

      const ops: [string, () => unknown, () => unknown][] = [
        ['keygen', () => jDsa.keygen(kgSeed), () => wDsa.keygen(kgSeed)],
        [
          'sign',
          () => jDsa.sign(pqMsg, jKeys.secretKey, { extraEntropy }),
          () => wDsa.sign(pqMsg, wKeys.secretKey, { extraEntropy }),
        ],
        [
          'verify',
          () => jDsa.verify(jSig, pqMsg, jKeys.publicKey),
          () => wDsa.verify(wSig, pqMsg, wKeys.publicKey),
        ],
      ];
      for (const [op, jFn, wFn] of ops) {
        const jsNs = await measureNs(jFn);
        const wNs = await measureNs(wFn);
        rows.push([`${name} ${op}`, fmtTime(jsNs), fmtTime(wNs), fmtSpeedup(jsNs / wNs)]);
      }
    }
    printTable('ML-DSA (FIPS 204)', ['algorithm', 'js', 'awasm', 'speedup'], rows, [1, 2, 3]);
  }

  // ---------------------------------------------------------------------------
  // 9. SLH-DSA (FIPS 205) — all 12 variants, JS vs wasm vs wasm_threads
  // ---------------------------------------------------------------------------
  const SLH_VARIANTS = [
    'slh_dsa_sha2_128f',
    'slh_dsa_shake_128f',
    'slh_dsa_sha2_192f',
    'slh_dsa_shake_192f',
    'slh_dsa_sha2_256f',
    'slh_dsa_shake_256f',
    'slh_dsa_sha2_128s',
    'slh_dsa_shake_128s',
    'slh_dsa_sha2_192s',
    'slh_dsa_shake_192s',
    'slh_dsa_sha2_256s',
    'slh_dsa_shake_256s',
  ] as const;
  if (anyMatch('SLH-DSA', SLH_VARIANTS)) {
    progress('SLH-DSA (all 12 variants)...');

    const rows: string[][] = [];
    for (const name of SLH_VARIANTS) {
      if (!matchFilter('SLH-DSA', name)) continue;
      progress(`  ${name}`);
      const jSlh = jsSlhDsa[name];
      const wSlh = wasm[name];
      const tSlh = wasm_threads[name];
      const kgSeed = seedBytes(`${name}-kg`, wSlh.lengths.seed!);
      const extraEntropy = seedBytes(`${name}-sign`, wSlh.lengths.signRand!);

      const jKeys = jSlh.keygen(kgSeed);
      const wKeys = wSlh.keygen(kgSeed);
      const tKeys = tSlh.keygen(kgSeed);
      eql(wKeys.publicKey, jKeys.publicKey, `${name} wasm pk mismatch`);
      eql(wKeys.secretKey, jKeys.secretKey, `${name} wasm sk mismatch`);
      eql(tKeys.publicKey, jKeys.publicKey, `${name} threads pk mismatch`);
      eql(tKeys.secretKey, jKeys.secretKey, `${name} threads sk mismatch`);

      const jSig = jSlh.sign(pqMsg, jKeys.secretKey, { extraEntropy });
      const wSig = wSlh.sign(pqMsg, wKeys.secretKey, { extraEntropy });
      const tSig = tSlh.sign(pqMsg, tKeys.secretKey, { extraEntropy });
      eql(wSig, jSig, `${name} wasm sig mismatch`);
      eql(tSig, jSig, `${name} threads sig mismatch`);
      eql(jSlh.verify(jSig, pqMsg, jKeys.publicKey), true);
      eql(wSlh.verify(wSig, pqMsg, wKeys.publicKey), true);
      eql(tSlh.verify(tSig, pqMsg, tKeys.publicKey), true);

      const isSlow = name.endsWith('s');
      const ops: [string, () => unknown, () => unknown, () => unknown, bigint][] = [
        [
          'keygen',
          () => jSlh.keygen(kgSeed),
          () => wSlh.keygen(kgSeed),
          () => tSlh.keygen(kgSeed),
          isSlow ? SLOW_TIME : FAST_TIME,
        ],
        [
          'sign',
          () => jSlh.sign(pqMsg, jKeys.secretKey, { extraEntropy }),
          () => wSlh.sign(pqMsg, wKeys.secretKey, { extraEntropy }),
          () => tSlh.sign(pqMsg, tKeys.secretKey, { extraEntropy }),
          isSlow ? SLOW_TIME : FAST_TIME,
        ],
        [
          'verify',
          () => jSlh.verify(jSig, pqMsg, jKeys.publicKey),
          () => wSlh.verify(wSig, pqMsg, wKeys.publicKey),
          () => tSlh.verify(tSig, pqMsg, tKeys.publicKey),
          FAST_TIME,
        ],
      ];
      for (const [op, jFn, wFn, tFn, maxTime] of ops) {
        const jsNs = await measureNs(jFn, maxTime);
        const wNs = await measureNs(wFn, maxTime);
        const tNs = await measureNs(tFn, maxTime);
        rows.push([
          `${name} ${op}`,
          fmtTime(jsNs),
          fmtTime(wNs),
          fmtTime(tNs),
          fmtSpeedup(jsNs / wNs),
          fmtSpeedup(jsNs / tNs),
        ]);
      }
    }
    printTable(
      'SLH-DSA (FIPS 205)',
      ['algorithm', 'js', 'awasm', 'awasm_threads', 'wasm vs js', 'threads vs js'],
      rows,
      [1, 2, 3, 4, 5]
    );
  }

  // ---------------------------------------------------------------------------
  // 10. Falcon
  // ---------------------------------------------------------------------------
  const FALCON_NAMES = ['falcon512', 'falcon512padded', 'falcon1024', 'falcon1024padded'] as const;
  if (anyMatch('Falcon', FALCON_NAMES)) {
    progress('Falcon...');
    const rows: string[][] = [];
    for (const name of FALCON_NAMES) {
      if (!matchFilter('Falcon', name)) continue;
      progress(`  ${name}`);
      const jFal = jsFalcon[name];
      const wFal = wasm[name];
      const kgSeed = seedBytes(`${name}-kg`, 48);
      const extraEntropy = seedBytes(`${name}-sign`, 48);

      const jKeys = jFal.keygen(kgSeed);
      const wKeys = wFal.keygen(kgSeed);
      eql(wKeys.publicKey, jKeys.publicKey, `${name} pk mismatch`);
      eql(wKeys.secretKey, jKeys.secretKey, `${name} sk mismatch`);

      const jSig = jFal.sign(pqMsg, jKeys.secretKey, { extraEntropy });
      const wSig = wFal.sign(pqMsg, wKeys.secretKey, { extraEntropy });
      eql(wSig, jSig, `${name} sig mismatch`);
      eql(jFal.verify(jSig, pqMsg, jKeys.publicKey), true);
      eql(wFal.verify(wSig, pqMsg, wKeys.publicKey), true);

      const ops: [string, () => unknown, () => unknown][] = [
        ['keygen', () => jFal.keygen(kgSeed), () => wFal.keygen(kgSeed)],
        [
          'sign',
          () => jFal.sign(pqMsg, jKeys.secretKey, { extraEntropy }),
          () => wFal.sign(pqMsg, wKeys.secretKey, { extraEntropy }),
        ],
        [
          'verify',
          () => jFal.verify(jSig, pqMsg, jKeys.publicKey),
          () => wFal.verify(wSig, pqMsg, wKeys.publicKey),
        ],
      ];
      for (const [op, jFn, wFn] of ops) {
        const jsNs = await measureNs(jFn);
        const wNs = await measureNs(wFn);
        rows.push([`${name} ${op}`, fmtTime(jsNs), fmtTime(wNs), fmtSpeedup(jsNs / wNs)]);
      }
    }
    printTable('Falcon', ['algorithm', 'js', 'awasm', 'speedup'], rows, [1, 2, 3]);
  }
}

try {
  await main();
} finally {
  WP.stop();
}
