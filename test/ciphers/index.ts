import { describe, it } from '@paulmillr/jsbt/test.js';
import { getCipherPlatforms, startTests } from '../platforms.ts';
const { test: aes } = await import('./noble-ciphers/test/aes.test.ts');
const { test: arx } = await import('./noble-ciphers/test/arx.test.ts');
const { test: basic } = await import('./noble-ciphers/test/basic.test.ts');
const { test: crosstest } = await import('./noble-ciphers/test/crosstest.test.ts');
const { test: siv } = await import('./noble-ciphers/test/siv.test.ts');
const { test: utils } = await import('./noble-ciphers/test/utils.test.ts');
const SKIP = new Set([
  // awasm uses fixed module scratch; local validation and zeroization tests cover this.
  'rejects invalid keys before allocation and wipes plaintext copies',
  // awasm copies overlapping input; async.test.ts checks the resulting ciphertext.
  'raw stream ciphers reject output that overlaps unread input',
  'raw stream ciphers handle overlapping nonce, data and output views',
  // awasm borrows nonce buffers and revalidates them at use time.
  'resizing the nonce buffer after construction cannot bypass length checks',
  'Poly1305 ciphers leave output untouched on invalid or detached keys; own their nonce',
  'Poly1305 ciphers reject outputs overlapping borrowed keys; nonce buffers are copied',
  // The awasm overlap and error contracts differ from noble's.
  'ChaCha-Poly1305 can reuse AAD storage after authenticating on decrypt',
  'CFB rejects overlapping src and dst with RangeError',
  'secretbox exposes the encryption reuse error and keeps open available',
  'secretbox rejects unexpected AAD',
  'single-AAD ciphers reject extra AAD',
  'CBC and ECB validate padding options at construction',
  'CBC and ECB options: own properties only, Object.prototype pollution ignored',
  'invalid encrypt input consumes the attempt',
  // awasm permits unaligned and forward-overlapping AES output; tested locally.
  ...['cbc', 'ctr', 'ecb'].flatMap((name) =>
    [128, 192, 256].map((bits) => `${name}_${bits} (re-use)`)
  ),
  // Dropped algorithms/features in awasm-noble (tested in @noble/ciphers only):
  'chacha8 basic round-trip',
  'short key',
  'small nonce',
  'output length',
  'raw stream ciphers reject oversized output buffers',
  'chacha20orig: libsodium raw stream carries into the high 32 bits',
  'salsa20: libsodium raw stream carries into the high 32 bits',
  'xsalsa20: libsodium raw stream carries into the high 32 bits',
  'counter=k continues the stream at block k',
  'last valid counter block 0xfffffffe succeeds',
  'poly1305_small reference matches vectors',
  'multiple updates',
  'matches poly1305_small across 128B 2-way, > 4 KB unaligned, splits, and extremal 0xff inputs',
]);
const SKIP_DESCRIBES = (name: string) =>
  name === 'AESKW' ||
  name.startsWith('aeskw') ||
  name.includes('_wrap') ||
  name.startsWith('Salsa20 (');
const suiteStack: string[] = [];
const curSuite = () => suiteStack[suiteStack.length - 1] || '';
const BT = {
  describe: (name: string, fn: () => void) => {
    if (SKIP_DESCRIBES(name)) return;
    suiteStack.push(name);
    try {
      describe(name, fn);
    } finally {
      suiteStack.pop();
    }
  },
  it: Object.assign((name: string, fn: () => unknown) => {
    const suite = curSuite();
    if (
      SKIP.has(name) ||
      name.endsWith(': web') ||
      name.startsWith('aeskw') ||
      name.includes('secretbox') ||
      (name === 'basic' && (suite.startsWith('chacha (') || suite.startsWith('poly1305 ('))) ||
      name.endsWith('owns the nonce (no reuse after caller mutation)')
    )
      return it.skip(name, fn);
    return it(name, fn);
  }, it),
};
const PLATFORMS = getCipherPlatforms();
for (const k in PLATFORMS) {
  aes(k, PLATFORMS[k], BT);
  arx(k, PLATFORMS[k], BT);
  basic(k, PLATFORMS[k], BT);
  crosstest(k, PLATFORMS[k], BT);
  siv(k, PLATFORMS[k], BT);
}
utils(BT);
await import('./async.test.ts');
await import('./chunks.test.ts');
await import('./ofb.test.ts');
await import('./threads-poison.test.ts');
await import('./zero.test.ts');

startTests(import.meta.url);
