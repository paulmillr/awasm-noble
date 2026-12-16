/*
Watch memory in async mode and crash if there is non-zero (except round constants in sha3 and worker related stuff)
*/

import { Definitions as CipherDefinitions } from '../src/ciphers.ts';
import { MODULES } from '../src/modules/index.ts';
import * as wasm from '../src/targets/wasm/index.ts';
import * as wasm_threads from '../src/targets/wasm_threads/index.ts';

const sleep = (ms: number, sig?: AbortSignal) =>
  new Promise<void>((res) => {
    if (sig?.aborted) return res();
    const t = setTimeout(res, ms);
    sig?.addEventListener(
      'abort',
      () => {
        clearTimeout(t);
        res(); // wake immediately (no throw)
      },
      { once: true }
    );
  });

function init() {
  /*
Main issue, how the to import modules?
- raw access to modules is probably bad thing, so we don't export them.
- but they need to be instantiated with real (wp pool stuff)
- but with lazy init they are not instantiated before.
  */
  const tmp = new Uint8Array(32);
  // NO_THREADS check is inlined (not platforms.dropThreads) because platforms.ts imports
  // this file — see dropThreads for the rationale.
  const libs = process.env.NO_THREADS ? { wasm } : { wasm, wasm_threads };
  for (const [ver, lib] of Object.entries(libs)) {
    for (const k in lib) {
      const fn = lib[k];
      if (typeof fn !== 'function') continue;
      if (k.startsWith('argon')) {
        fn(tmp, tmp, { m: 32, t: 3, p: 4 });
        continue;
      }
      if (k === 'scrypt') {
        fn(tmp, tmp, { N: 2, r: 8, p: 1 });
        continue;
      }
      const def = CipherDefinitions[k as keyof typeof CipherDefinitions]?.def;
      if (def) {
        const { nonceLength } = def;
        if (nonceLength !== undefined) {
          fn(tmp, tmp.subarray(0, nonceLength));
          continue;
        }
      }
      fn(tmp);
    }
  }
}

const PQ_READONLY_SEGS = new Set([
  'rc',
  'constants',
  'zetas',
  'zetasQinv',
  'zLen4',
  'zLen4Qinv',
  'zLen2',
  'zLen2Qinv',
  'zLen1',
  'zLen1Qinv',
  'izLen1',
  'izLen1Qinv',
  'izLen2',
  'izLen2Qinv',
  'izLen4',
  'izLen4Qinv',
  'gammas',
  'gammasQinv',
  'kInit',
  'k256',
  'k512',
  'rcInit',
  'gauss1024',
  'ntruInvN0',
  'ntruInvN1',
  'roots',
  'zetasQ',
  'zetasCheck',
  'ntruZ0',
  'ntruIz0',
  'ntruZ1',
  'ntruIz1',
]);

export function watchMemory() {
  init();
  const ac = new AbortController();
  const ready = (async () => {
    const mem: Record<string, { memory: Uint8Array; ranges: [number, number][] }> = {};
    const mods: [string, string[]][] = Object.keys(MODULES).map((m) => [
      m,
      process.env.NO_THREADS ? ['wasm'] : ['wasm', 'wasm_threads'],
    ]);
    mods.push(
      ['ml_kem', ['wasm']],
      ['ml_dsa', ['wasm']],
      ['falcon', ['wasm']],
      ['slh_sha2', process.env.NO_THREADS ? ['wasm'] : ['wasm', 'wasm_threads']],
      ['slh_shake', process.env.NO_THREADS ? ['wasm'] : ['wasm', 'wasm_threads']]
    );
    for (const [mod, vers] of mods) {
      for (const ver of vers) {
        const curMod = (await import(`../src/targets/${ver}/${mod}.js`)).default();
        const skip: [number, number][] = [];
        for (const k in curMod.segments) {
          // Public non-secret constant tables and worker pool state are expected to be non-zero.
          if (PQ_READONLY_SEGS.has(k) || k.startsWith('_worker')) {
            const s = curMod.segments[k];
            if (Array.isArray(s)) continue;
            skip.push([s.byteOffset, s.byteOffset + s.byteLength]);
          }
        }
        skip.sort((a, b) => a[0] - b[0]);
        const ranges: [number, number][] = [];
        let p = 0;
        for (let i = 0; i < skip.length; i++) {
          const [s, e] = skip[i];
          if (p < s) ranges.push([p, s - p]); // [pos,len]
          p = e;
        }
        if (p < curMod.memory.length) ranges.push([p, curMod.memory.length - p]);
        mem[`${mod}_${ver}`] = { memory: curMod.memory, ranges };
      }
    }
    return mem;
  })();
  return async () => {
    ac.abort();
    const mem = await ready;
    if (!process.env.CHECK_ZEROIZE) return;
    for (const k in mem) {
      const { memory, ranges } = mem[k];
      for (const [pos, len] of ranges) {
        for (let i = pos, end = pos + len; i < end; i++) {
          if (memory[i] !== 0) throw new Error(`non zero memory: ${k}, ${i} value=${memory[i]}`);
        }
      }
    }
  };
}

/*
Print addresses: Object.entries(mod.segments).map(([k,v])=>[k, v.byteOffset, v.byteLength])

*/
