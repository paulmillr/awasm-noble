import { should } from '@paulmillr/jsbt/test.js';
import * as js from '../src/targets/js/index.ts';
import * as wasm from '../src/targets/wasm/index.ts';
// import * as js_threads from '../src/targets/js_threads/index.ts';
import { expand, extract, hkdf } from '../src/hkdf.ts';
import { hmac } from '../src/hmac.ts';
import { pbkdf2, SCRYPT_BATCH } from '../src/kdf.ts';
import * as wasm_threads from '../src/targets/wasm_threads/index.ts';
import { watchMemory } from './zero-check.ts';

// Threaded targets saturate every core via the worker pool; NO_THREADS=1 drops them so a
// test run can coexist with benchmarks or other work without invalidating either.
export const dropThreads = <T extends Record<string, any>>(obj: T): T =>
  process.env.NO_THREADS
    ? (Object.fromEntries(Object.entries(obj).filter(([k]) => !k.includes('threads'))) as T)
    : obj;
export const PLATFORMS = dropThreads({
  js,
  // js_threads,
  wasm_threads,
  wasm,
});

const SLOT = '__NOBLE_TEST_PLATFORMS__';
const wrapCipher = (platform: Record<string, any>) => {
  const copy = (fn: any, run: (...args: any[]) => any) => Object.assign(run, fn);
  const stream = (fn: any) =>
    fn &&
    copy(fn, (key: any, nonce: any, data: any, out?: any, counter?: any) =>
      (counter === undefined ? fn(key, nonce) : fn(key, nonce, { counter })).encrypt(data, out)
    );
  return {
    ...platform,
    chacha20: stream(platform.chacha20),
    xchacha20: stream(platform.xchacha20),
    web: {},
  };
};
// slow-runtime rewrites PLATFORMS after module load, so compute wrapped ciphers lazily.
export const getCipherPlatforms = () =>
  Object.fromEntries(
    Object.entries(PLATFORMS).map(([name, platform]) => [name, wrapCipher(platform)])
  );
const wrapHash = (platform: Record<string, any>) => {
  const shared = {
    ...platform,
    // Dropped Blake1 hashes: placeholders let noble-hashes' getHashes() prune them via !obj.
    blake224: {},
    blake256: {},
    blake384: {},
    blake512: {},
    hmac,
    hkdf,
    extract,
    expand,
    // Shared noble-hashes tests need the resident scrypt batch size here, not the old N+p estimate.
    scryptMaxmemFormula: '128*r*N*maxP',
    scryptMaxmem: ({ N, r, p }: any) =>
      128 * r * N * Math.min(p, Math.floor(SCRYPT_BATCH / (2 * r))),
    pbkdf2: (hash: any, password: any, salt: any, opts: any) => pbkdf2(hash)(password, salt, opts),
    pbkdf2Async: (hash: any, password: any, salt: any, opts: any) =>
      pbkdf2(hash).async(password, salt, opts),
  } as Record<string, any>;
  if (platform.scrypt)
    shared.scryptAsync = (password: any, salt: any, opts: any) =>
      platform.scrypt.async(password, salt, opts);
  if (platform.argon2d)
    shared.argon2dAsync = (password: any, salt: any, opts: any) =>
      platform.argon2d.async(password, salt, opts);
  if (platform.argon2i)
    shared.argon2iAsync = (password: any, salt: any, opts: any) =>
      platform.argon2i.async(password, salt, opts);
  if (platform.argon2id)
    shared.argon2idAsync = (password: any, salt: any, opts: any) =>
      platform.argon2id.async(password, salt, opts);
  return shared;
};
export const sharePlatforms = (kind: 'ciphers' | 'hashes') => {
  const shared = ((globalThis as Record<string, unknown>)[SLOT] ||= {}) as Record<string, unknown>;
  if (kind !== 'hashes') return;
  shared[kind] = Object.fromEntries(
    Object.entries(PLATFORMS).map(([name, platform]) => [name, wrapHash(platform)])
  );
};

import { pathToFileURL } from 'node:url';
import { WP } from '../src/workers.ts';
// Custom wrappers/hacks to run after all tests. Note, this is important that those used only once per test run, so we
// need to early return if file is required
export const startTests = (importMetaUrl: string) => {
  const proc = globalThis['process'];
  if (importMetaUrl !== pathToFileURL(proc.argv[1]).href) return;
  if (process.env.CHECK_ZEROIZE) should.opts.FAST = 0;
  const stopWatch = watchMemory();
  // Quick hack to make tests exit in deno
  const isDeno = 'deno' in process.versions; // https://github.com/denoland/deno/issues/24864 etc
  if (isDeno) should('terminate workers', () => WP.stop());
  should('stop watch memory', () => stopWatch());
  should.runWhen(importMetaUrl);
};
