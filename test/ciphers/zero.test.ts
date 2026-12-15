import { should } from '@paulmillr/jsbt/test.js';
import { MODULES } from '../../src/modules/index.ts';
import { Definitions as CipherDefinitions } from '../../src/ciphers.ts';
import * as wasm from '../../src/targets/wasm/index.ts';
import * as wasm_threads from '../../src/targets/wasm_threads/index.ts';
import { WP } from '../../src/workers.ts';

const CIPHER_MODS = Object.keys(MODULES).filter((k) => {
  const fn = MODULES[k as keyof typeof MODULES].fn;
  return (
    fn === 'genSalsaAead' || fn === 'genChacha' || fn === 'genChachaAead' || fn.startsWith('genAes')
  );
});

const SKIP = (k: string) => k === 'rc' || k === 'constants' || k.startsWith('_worker');
const tmp = new Uint8Array(128);
for (let i = 0; i < tmp.length; i++) tmp[i] = (i * 13 + 7) & 0xff;

const ranges = (mem: Uint8Array, segments: Record<string, Uint8Array | Uint32Array>) => {
  const skip: [number, number][] = [];
  for (const k in segments) {
    if (!SKIP(k)) continue;
    const s = segments[k];
    if (Array.isArray(s)) continue;
    skip.push([s.byteOffset, s.byteOffset + s.byteLength]);
  }
  skip.sort((a, b) => a[0] - b[0]);
  const out: [number, number][] = [];
  let p = 0;
  for (let i = 0; i < skip.length; i++) {
    const [s, e] = skip[i];
    if (p < s) out.push([p, s - p]);
    p = e;
  }
  if (p < mem.length) out.push([p, mem.length - p]);
  return out;
};

const runCipher = (name: string, fn: any) => {
  const def = CipherDefinitions[name as keyof typeof CipherDefinitions]?.def;
  if (!def) return;
  const key = tmp.subarray(0, 32);
  const nonce = def.nonceLength === undefined ? undefined : tmp.subarray(0, def.nonceLength);
  const ctx = nonce === undefined ? fn(key) : fn(key, nonce);
  const msg = name === 'ecb' || name === 'cbc' ? tmp.subarray(0, 32) : tmp.subarray(0, 48);
  const enc = ctx.encrypt(msg);
  ctx.decrypt(enc);
};

should('ciphers memory zeroized after use', async () => {
  const libs = { wasm, wasm_threads };
  for (const [ver, lib] of Object.entries(libs)) {
    for (const name in CipherDefinitions) {
      const fn = (lib as Record<string, any>)[name];
      if (typeof fn !== 'function') continue;
      try {
        runCipher(name, fn);
      } catch (e) {
        throw new Error(`cipher usage failed: ${name}_${ver}: ${(e as Error).message}`);
      }
    }
  }
  const leaks: string[] = [];
  for (const mod of CIPHER_MODS) {
    for (const ver of ['wasm', 'wasm_threads'] as const) {
      const curMod = (await import(`../../src/targets/${ver}/${mod}.js`)).default();
      const checkRanges = ranges(curMod.memory, curMod.segments);
      for (const [pos, len] of checkRanges) {
        for (let i = pos, end = pos + len; i < end; i++) {
          if (curMod.memory[i] !== 0) {
            leaks.push(`non zero memory: ${mod}_${ver}, ${i} value=${curMod.memory[i]}`);
            if (leaks.length >= 32) break;
          }
        }
        if (leaks.length >= 32) break;
      }
      if (leaks.length >= 32) break;
    }
    if (leaks.length >= 32) break;
  }
  if (leaks.length) throw new Error(leaks.join('\n'));
});

if (!process.env.NO_THREADS) {
  should('ciphers multi-half threaded memory zeroized after use', async () => {
    await WP.waitOnline();
    const big = new Uint8Array(3 * 1024 * 1024 + 17);
    for (let i = 0; i < big.length; i++) big[i] = (i * 29 + 5) & 0xff || 1;
    const key = big.subarray(0, 32);
    const names = [
      'chacha20',
      'chacha20poly1305',
      'xsalsa20poly1305',
      'ecb',
      'cbc',
      'ctr',
      'gcm',
      'gcmsiv',
      'aessiv',
    ] as const;
    for (const name of names) {
      const def = CipherDefinitions[name].def;
      const fn = (wasm_threads as any)[name];
      const nonce =
        def.nonceLength === undefined ? undefined : big.subarray(64, 64 + def.nonceLength);
      const ctx = nonce === undefined ? fn(key) : fn(key, nonce);
      // Warm/install then run > 2.5 MiB double-buffered encrypt + decrypt.
      ctx.encrypt(big.subarray(0, 32));
    }
    await WP.waitOnline();
    const leaks: string[] = [];
    for (const name of names) {
      const entry = CipherDefinitions[name];
      const fn = (wasm_threads as any)[name];
      const nonce =
        entry.def.nonceLength === undefined
          ? undefined
          : big.subarray(64, 64 + entry.def.nonceLength);
      const ctx = nonce === undefined ? fn(key) : fn(key, nonce);
      const enc = ctx.encrypt(big);
      ctx.decrypt(enc);
      const curMod = (await import(`../../src/targets/wasm_threads/${entry.mod}.js`)).default(
        {},
        WP
      );
      for (const [pos, len] of ranges(curMod.memory, curMod.segments)) {
        for (let i = pos, end = pos + len; i < end; i++) {
          if (curMod.memory[i] !== 0) {
            leaks.push(
              `non zero memory after multi-half: ${name}_wasm_threads, ${i} value=${curMod.memory[i]}`
            );
            break;
          }
        }
        if (leaks.length >= 16) break;
      }
    }
    if (leaks.length) throw new Error(leaks.join('\n'));
  });
}

should.runWhen(import.meta.url);
