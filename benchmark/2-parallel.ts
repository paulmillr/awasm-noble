import bench from '@paulmillr/jsbt/benchmark.js';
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
  '1mb': rbuf(1024 * 1024),
  '10mb': rbuf(1024 * 1024 * 10),
  '100mb': rbuf(1024 * 1024 * 100),
  '1gb': rbuf(1024 * 1024 * 1024),
};

async function main_threads() {
  const CHUNKS = 128;
  const data = BUFFERS['10mb'];
  const opts = { bytes: data.byteLength * CHUNKS };
  const cdata = BUFFERS['10mb'];
  const copts = { bytes: cdata.byteLength };
  const libs = wasm_threads;

  const chunks = Array(CHUNKS).fill(data);
  await WP.waitOnline();

  // prettier-ignore
  const hashes = ['sha256', 'sha512', 'sha3_256', 'sha3_512', 'turboshake128', 'blake2b', 'blake2s'];
  const { chacha20poly1305, gcm, gcmsiv, chacha20, ecb, cbc, ctr } = libs;
  // prettier-ignore
  const key = rbuf(32), n12 = rbuf(12), n16 = rbuf(16), n24 = rbuf(24);
  // Warm up workers and cipher constructors before measuring.
  let start = Date.now();
  while (5000 > Date.now() - start) {
    await libs.sha256.parallel(chunks);
    await chacha20poly1305(key, n12).encrypt(cdata);
  }
  const verifyHash = (title: string, hash: any, parts: Uint8Array[]) => {
    const ref = hash(parts[0]);
    const got = hash.parallel(parts);
    eql(got.length, parts.length, `${title}: parallel output length`);
    eql(got[0], ref, `${title}: lane 0 mismatch`);
    eql(got[got.length - 1], ref, `${title}: last lane mismatch`);
  };
  const verifyCipher = (
    title: string,
    make: () => { encrypt(m: Uint8Array): Uint8Array; decrypt(c: Uint8Array): Uint8Array }
  ) => {
    const ct = make().encrypt(cdata);
    eql(make().decrypt(ct), cdata, `${title}: encrypt/decrypt round-trip mismatch`);
  };
  console.log(`# hashes, input: ${CHUNKS}x1mb, +threads`);
  for (const title of hashes) {
    const hash = libs[title];
    verifyHash(title, hash, chunks);
    await bench(title, () => hash.parallel(chunks), opts);
  }
  verifyHash(`blake3 ${CHUNKS}x1mb`, libs.blake3, chunks);
  await bench(`blake3 ${CHUNKS}x1mb`, () => libs.blake3.parallel(chunks), opts);
  const b3buf = [BUFFERS['1gb']];
  verifyHash('blake3 1x1gb', libs.blake3, b3buf);
  await bench('blake3 1x1gb', () => libs.blake3.parallel(b3buf), {
    bytes: b3buf[0].byteLength,
  });
  verifyHash(`kt128 ${CHUNKS}x1mb`, libs.kt128, chunks);
  await bench(`kt128 ${CHUNKS}x1mb`, () => libs.kt128.parallel(chunks), opts);
  verifyHash('kt128 1x1gb', libs.kt128, b3buf);
  await bench('kt128 1x1gb', () => libs.kt128.parallel(b3buf), {
    bytes: b3buf[0].byteLength,
  });
  const hashes2 = ['ripemd160', 'md5', 'sha1'];
  for (const title of hashes2) {
    const hash = libs[title];
    verifyHash(title, hash, chunks);
    await bench(title, () => hash.parallel(chunks), opts);
  }

  console.log(`# ciphers, input: 10mb, +threads`);
  verifyCipher('chacha20poly1305', () => chacha20poly1305(key, n12));
  await bench('chacha20poly1305', () => chacha20poly1305(key, n12).encrypt(cdata), copts);
  verifyCipher('aes-gcm-256', () => gcm(key, n12));
  await bench('aes-gcm-256', () => gcm(key, n12).encrypt(cdata), copts);
  verifyCipher('aes-gcm-siv-256', () => gcmsiv(key, n12));
  await bench('aes-gcm-siv-256', () => gcmsiv(key, n12).encrypt(cdata), copts);
  verifyCipher('chacha20', () => chacha20(key, n12));
  await bench('chacha20', () => chacha20(key, n12).encrypt(cdata), copts);
  verifyCipher('aes-ecb-256', () => ecb(key));
  await bench('aes-ecb-256', () => ecb(key).encrypt(cdata), copts);
  verifyCipher('aes-cbc-256', () => cbc(key, n16));
  await bench('aes-cbc-256', () => cbc(key, n16).encrypt(cdata), copts);
  verifyCipher('aes-ctr-256', () => ctr(key, n16));
  await bench('aes-ctr-256', () => ctr(key, n16).encrypt(cdata), copts);
}

try {
  await main_threads();
} finally {
  WP.stop();
}
