# AWASM noble

> WASM, but paranoia-friendly

Auditable WASM implementation of cryptographic hashes & ciphers.

- 🔒 Auditable: reproducible binaries produced from JS source code
- 🏎 Fast: [10-17 GB/s hashing](#speed), 7 GB/s for ChaCha20
- 🔍 Reliable: tests from noble packages, zeroization tests
- Two backends: simd wasm and multi-core wasm_threads
- 🔗 Synchronous by default, with optional async methods
- 🦘 Includes SHA2, SHA3, RIPEMD, MD5, BLAKE, PBKDF, Scrypt, Argon2, Salsa, ChaCha, AES
- 🪶 Lightweight: unused code is excluded from your builds

### This library belongs to _noble_ cryptography

> **noble-cryptography** — high-security, easily auditable set of contained cryptographic libraries and tools.

- Zero or minimal dependencies
- PGP-signed releases and transparent NPM builds
- All libraries:
  [ciphers](https://github.com/paulmillr/noble-ciphers),
  [curves](https://github.com/paulmillr/noble-curves),
  [hashes](https://github.com/paulmillr/noble-hashes),
  [post-quantum](https://github.com/paulmillr/noble-post-quantum),
  5kb [secp256k1](https://github.com/paulmillr/noble-secp256k1) /
  [ed25519](https://github.com/paulmillr/noble-ed25519), wasm [awasm-noble](https://github.com/paulmillr/awasm-noble)
- [Check out the homepage](https://paulmillr.com/noble/)
  for reading resources, documentation, and apps built with noble

## Usage

> `npm install @awasm/noble`

```ts
import { sha224, sha256, sha384, sha512, sha512_224, sha512_256 } from '@awasm/noble';
import { md5, ripemd160, sha1 } from '@awasm/noble';
import { blake2b, blake2s, blake3 } from '@awasm/noble';
import { keccak_224, keccak_256, keccak_384, keccak_512,
  sha3_224, sha3_256, sha3_384, sha3_512,
  shake128, shake128_32, shake256, shake256_64,
  turboshake128, turboshake256, kt128, kt256 } from '@awasm/noble';
import { argon2d, argon2i, argon2id, scrypt } from '@awasm/noble';
import { pbkdf2 } from '@awasm/noble/kdf.js';
import { hmac } from '@awasm/noble/hmac.js';
import { hkdf } from '@awasm/noble/hkdf.js';
import {
  chacha20poly1305, xchacha20poly1305, xsalsa20poly1305, gcm, gcmsiv,
  aessiv, ctr, cbc, cfb, ofb, ecb,
  chacha20, xchacha20,
} from '@awasm/noble';

blake3(new Uint8Array([0xca, 0xfe]));
```

<!-- TOC start -->

* [Usage](#usage)
  + [Interface](#interface)
  + [Backends: wasm, wasm_threads](#backends-wasm-wasm_threads)
  + [Threads](#threads)
  + [Streaming](#streaming)
  + [Async](#async)
  + [Zero-allocation](#zero-allocation)
* [Examples](#examples)
  + [KangarooTwelve & TurboSHAKE](#kangarootwelve--turboshake)
  + [Encrypt with XChaCha20Poly1305](#encrypt-with-xchacha20poly1305)
  + [Encrypt with AES](#encrypt-with-aes)
  + [Auto-managed nonce](#auto-managed-nonce)
  + [Async ciphers with progress](#async-ciphers-with-progress)
  + [Streaming ciphers](#streaming-ciphers)
  + [Scrypt, Argon, PBKDF](#scrypt-argon-pbkdf)
* [Internals](#internals)
  + [What is the build process?](#what-is-the-build-process)
  + [Why one package for hashes & ciphers?](#why-one-package-for-hashes--ciphers)
  + [Differences from noble](#differences-from-noble)
  + [Deno and Web Workers](#deno-and-web-workers)
* [Speed](#speed)
  + [wasm_threads](#wasm_threads)
  + [wasm (no threads)](#wasm-no-threads)
* [License](#license)

<!-- TOC end -->

### Interface

Hashes can be called in the following ways:

```js
import { blake3 } from '@awasm/noble';

const msg = new Uint8Array(64);
const msg1 = msg;
const msg2 = msg;
const opts = {};

blake3(msg);
blake3(msg, opts);
await blake3.async(msg);
blake3.chunks([msg.slice(0, 32), msg.slice(32, 64)]);
blake3.parallel([msg1, msg2]);
blake3.create().update(msg1).update(msg2).digest();
await blake3.stream(new Blob([msg]).stream());
```

Ciphers have following interfaces:

```js
import { chacha20poly1305 } from '@awasm/noble';

const key = new Uint8Array(32);
const nonce = new Uint8Array(12);
const data = new Uint8Array([1, 2, 3]);
const cipher = chacha20poly1305(key, nonce /*, ...optionalArgs */);
const encrypted = cipher.encrypt(data); // sync
cipher.decrypt(encrypted);

await chacha20poly1305(key, nonce).encrypt.async(data); // async
await chacha20poly1305(key, nonce).decrypt.async(encrypted);

const enc = chacha20poly1305(key, nonce).encrypt.create();
enc.update(data);
const streamed = enc.finish(); // streaming
const dec = chacha20poly1305(key, nonce).decrypt.create();
dec.update(streamed.data);
dec.finish(streamed.tag);
```

KDFs are `kdf(password, salt, opts?)` and `kdf.async(...)`.

### Backends: wasm, wasm_threads

```ts
import { sha256 } from '@awasm/noble'; // wasm
import { sha256 as sha256wasm_threads } from '@awasm/noble/wasm_threads.js';

for (const hash of [sha256, sha256wasm_threads]) {
  console.log(hash(new Uint8Array([1, 2, 3])));
}
```

1. **wasm:** JS files containing wasm binaries in base64 strings. Requires `wasm-unsafe-eval` CORS policy to work.
    - Check out [`examples`](./examples) for node.js & vercel example of proper headers
2. **wasm_threads:** identical to wasm, but faster due to web workers. Requires `Cross-Origin-Opener-Policy: same-origin` & `Cross-Origin-Embedder-Policy: require-corp` CORS policies to work.
    - Check out [`examples`](./examples) for node.js & vercel example of proper headers

### Threads

```ts
import { blake3, kt128, sha256, xchacha20poly1305 } from '@awasm/noble/wasm_threads.js';
import { deepStrictEqual } from 'node:assert';

blake3(new Uint8Array(1024 * 1024 * 1024)); // 1gb
kt128(new Uint8Array(1024 * 1024 * 1024)); // 1gb

deepStrictEqual(sha256.parallel([new Uint8Array([1, 2, 3]), new Uint8Array([4, 5, 6])]), [
  sha256(new Uint8Array([1, 2, 3])),
  sha256(new Uint8Array([4, 5, 6])),
]);
```

```ts
// Benchmark blake3 / kt128
import { blake3, kt128 } from '@awasm/noble/wasm_threads.js';
import { WP } from '@awasm/noble/workers.js';
async function main() {
  function hex(bytes: Uint8Array) {
    return Array.from(bytes)
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join('');
  }
  await WP.waitOnline();
  for (let i = 0; i < 5; i++) {
    const input = new Uint8Array(1024 * 1024 * 1024).fill(i); // 1GB
    const start = Date.now();
    const res = kt128(input); // or blake3(input)
    console.log('hashed 1gb in', Date.now() - start, 'ms, result:', hex(res));
  }
}
main();
```

Default backend (WASM) uses SIMD for parallel execution.

`wasm_threads` also use web worker based threads.
It requires `Cross-Origin-Opener-Policy: same-origin` & `Cross-Origin-Embedder-Policy: require-corp`
CORS policies to work.
Check out [`examples`](./examples) for node.js & vercel example of proper headers.

BLAKE3, KangarooTwelve (`kt128` / `kt256`), and most ciphers parallelize a single large input across
SIMD and worker threads. Sequential primitives (e.g. SHA256, TurboSHAKE, AES-CBC) can't parallelize
one large input across threads, but hashes still parallelize multiple inputs using `hash.parallel(inputs)`.
Use `await WP.waitOnline()` from `@awasm/noble/workers.js` if you want all worker threads initialized
before timing or running a workload.

### Streaming

```ts
import { sha256 } from '@awasm/noble';

sha256
  .create()
  .update(new Uint8Array([1, 2, 3]))
  .update(new Uint8Array([4, 5, 6]))
  .digest();

sha256.chunks([new Uint8Array([1, 2, 3]), new Uint8Array([4, 5, 6])]);

const controller = new AbortController();
await sha256.stream(new Blob([new Uint8Array([1, 2, 3])]).stream(), {
  signal: controller.signal,
});
```

Prefer `.chunks()` for multiple <1mb inputs; prefer streaming `.create().update()` or `.stream()` for >=1mb inputs.

For BLAKE2s and BLAKE2b, choose the digest length when creating the stream, e.g.
`blake2s.create({ dkLen: 16 })`. The length affects every compression step.
Passing a different `dkLen` to `digest()` throws.

### Async

```ts
import { sha256 } from '@awasm/noble';
import { deepStrictEqual } from 'node:assert';

deepStrictEqual(sha256(new Uint8Array([1, 2, 3])), await sha256.async(new Uint8Array([1, 2, 3])));
deepStrictEqual(
  sha256.parallel([new Uint8Array([1, 2, 3])]),
  await sha256.parallel.async([new Uint8Array([1, 2, 3])])
);
deepStrictEqual(
  sha256.chunks([new Uint8Array([1, 2, 3])]),
  await sha256.chunks.async([new Uint8Array([1, 2, 3])])
);
```

### Zero-allocation

```ts
import { sha256 } from '@awasm/noble';
import { deepStrictEqual } from 'node:assert';

const out = new Uint8Array(sha256.outputLen);
sha256(new Uint8Array([1, 2, 3]), { out });
deepStrictEqual(out, sha256(new Uint8Array([1, 2, 3])));
```

`hash.parallel(messages, { out })` accepts a flat buffer or one exact-size view per
message. Output views must be disjoint. If output overlaps input or key material,
the implementation may use temporary storage to preserve unread bytes.

```ts
import { ctr } from '@awasm/noble';
import { deepStrictEqual } from 'node:assert';

const key = new Uint8Array(32).fill(1);
const nonce = new Uint8Array(16).fill(2);
const msg = new Uint8Array(64).fill(7);
const c = ctr(key, nonce);

const encOut = new Uint8Array(msg.length);
c.encrypt(msg, encOut);
const decOut = new Uint8Array(msg.length);
c.decrypt(encOut, decOut);
deepStrictEqual(decOut, msg);
```

All ciphers accept an optional caller-provided `output` buffer (`encrypt(plaintext, output)`,
`decrypt(ciphertext, output)`, `stream.update(data, output)`). `chacha20` and `xchacha20` require
`output` to match the exact input length, `cfb` rejects overlapping input/output buffers, and AEAD
decryption wipes any bytes written into caller `output` if tag verification fails.

## Examples

### KangarooTwelve & TurboSHAKE

```ts
import { kt128, kt256, turboshake128, turboshake256 } from '@awasm/noble';

const msg = new TextEncoder().encode('hello noble');
const h1 = kt128(msg);
const h2 = kt256(msg, { dkLen: 64, personalization: new Uint8Array([1, 2, 3]) });

const t1 = turboshake128(msg, { dkLen: 32, D: 0x1f });
const t2 = turboshake256.create({ D: 0x06 }).update(msg).xof(64);
```

### Encrypt with XChaCha20Poly1305

```ts
import { xchacha20poly1305 } from '@awasm/noble';

const key = new Uint8Array(32).fill(7);
const nonce = new Uint8Array(24).fill(9);
const data = new TextEncoder().encode('hello noble');
const chacha = xchacha20poly1305(key, nonce);
const ciphertext = chacha.encrypt(data);
const data_ = chacha.decrypt(ciphertext);
```

### Encrypt with AES

```ts
import { deepStrictEqual } from 'node:assert';
import { gcm, gcmsiv, aessiv, ctr, cfb, cbc, ofb, ecb } from '@awasm/noble';

const plaintext = new Uint8Array(32).fill(16);
const key = new Uint8Array(32).fill(1);
const nonce12 = new Uint8Array(12).fill(2);
const nonce16 = new Uint8Array(16).fill(3);
for (const cipher of [gcm, gcmsiv, aessiv]) {
  const ct = cipher(key, nonce12).encrypt(plaintext);
  deepStrictEqual(cipher(key, nonce12).decrypt(ct), plaintext);
}
for (const cipher of [ctr, cbc, cfb, ofb]) {
  const ct = cipher(key, nonce16).encrypt(plaintext);
  deepStrictEqual(cipher(key, nonce16).decrypt(ct), plaintext);
}
deepStrictEqual(ecb(key).decrypt(ecb(key).encrypt(plaintext)), plaintext);
```

### Auto-managed nonce

```ts
import { deepStrictEqual } from 'node:assert';
import { xchacha20poly1305 } from '@awasm/noble';
import { managedNonce } from '@awasm/noble/utils.js';

const key = new Uint8Array(32).fill(4);
const chacha = managedNonce(xchacha20poly1305)(key);
const data = new TextEncoder().encode('hello noble');
const ciphertext = chacha.encrypt(data);
deepStrictEqual(chacha.decrypt(ciphertext), data);
```

### Async ciphers with progress

```ts
import { deepStrictEqual } from 'node:assert';
import { ctr, gcm } from '@awasm/noble';

const msg = Uint8Array.from({ length: 8192 }, (_, i) => i & 0xff);
const key = new Uint8Array(32).fill(8);
const nonce16 = new Uint8Array(16).fill(9);
const nonce12 = new Uint8Array(12).fill(10);
const aad = new Uint8Array(33).fill(11);

const ctrSync = ctr(key, nonce16).encrypt(msg);
const ctrAsync = await ctr(key, nonce16).encrypt.async(msg, undefined, { asyncTick: 0 });
deepStrictEqual(ctrAsync, ctrSync);
deepStrictEqual(await ctr(key, nonce16).decrypt.async(ctrAsync, undefined, { asyncTick: 0 }), msg);

const gcmSync = gcm(key, nonce12, aad).encrypt(msg);
const gcmAsync = await gcm(key, nonce12, aad).encrypt.async(msg, undefined, { asyncTick: 0 });
deepStrictEqual(gcmAsync, gcmSync);
deepStrictEqual(await gcm(key, nonce12, aad).decrypt.async(gcmAsync, undefined, { asyncTick: 0 }), msg);
```

### Streaming ciphers

```ts
import { ctr } from '@awasm/noble';

const key = new Uint8Array(32).fill(5);
const nonce = new Uint8Array(16).fill(6);
const msg = new Uint8Array(1024).fill(7);

const enc = ctr(key, nonce).encrypt.create();
const c1 = enc.update(msg.subarray(0, 256));
const c2 = enc.update(msg.subarray(256, 1024));
const tail = enc.finish().data;

const dec = ctr(key, nonce).decrypt.create();
const p1 = dec.update(c1);
const p2 = dec.update(c2);
const end = dec.finish().data;
```

An `update()` call can return fewer bytes than it receives or emit bytes buffered
by an earlier call. Keep every result, including `finish().data`. CBC and ECB
allow blocks to span updates and check final alignment at `finish()`. Padded
decryption holds the last block until the padding has been checked.

### Scrypt, Argon, PBKDF

```ts
import { scrypt } from '@awasm/noble';
const scr1 = scrypt('password', 'salt', { N: 2 ** 16, r: 8, p: 1, dkLen: 32 });
const scr2 = await scrypt.async('password', 'salt', { N: 2 ** 16, r: 8, p: 1, dkLen: 32 });

import { argon2d, argon2i, argon2id } from '@awasm/noble';
const arg1 = argon2id('password', 'saltsalt', { t: 2, m: 65536, p: 1, maxmem: 2 ** 32 - 1 });
const arg2 = argon2d('password', 'saltsalt', { t: 2, m: 65536, p: 1, maxmem: 2 ** 32 - 1 });
const arg3 = argon2i('password', 'saltsalt', { t: 2, m: 65536, p: 1, maxmem: 2 ** 32 - 1 });
const arg4 = await argon2i.async('password', 'saltsalt', {
  t: 2,
  m: 65536,
  p: 1,
  maxmem: 2 ** 32 - 1,
});

import { sha256 } from '@awasm/noble';
import { pbkdf2 } from '@awasm/noble/kdf.js';
const pbkey1 = pbkdf2(sha256)('password', 'salt', { c: 524288, dkLen: 32 });
const pbkey2 = pbkdf2(sha256).async('password', 'salt', { c: 524288, dkLen: 32 });
```

All KDFs support onProgress callback (even in sync version, which allows display progress bar in CLI scripts).
Also, we now support overriding `nextTick` function which used to return control, which means it could be replaced with
`sleep` or other implementation when desired (https://github.com/paulmillr/noble-hashes/issues/113)

```ts
import { scrypt } from '@awasm/noble';

const scr3 = await scrypt.async(Uint8Array.from([1, 2, 3]), Uint8Array.from([4, 5, 6]), {
  N: 2 ** 17,
  r: 8,
  p: 1,
  dkLen: 32,
  asyncTick: 10, // return control after this amount of ms
  onProgress(percentage) {
    console.log('progress', percentage);
  },
  nextTick: async () => {},
  maxmem: 2 ** 32, // resident memory = 128 * r * N * maxP (maxP = min(p, floor(16 / (2 * r))))
});
```

## Internals

To set up the repository:

```sh
git submodule update --init --recursive
npm install
npm run build
npm test
npm run test:zeroize
```

Contribution is easy!

### What is the build process?

1. `node scripts/build-targets.ts` script compiles `src/modules` into `src/targets`.
    - The script is using [awasm-compiler](https://github.com/paulmillr/awasm-compiler)
    - Some lines are included into generated files, check out the script for details
2. Typescript compiles `src` directory into root

### Why one package for hashes & ciphers?

- There should always be ONE worker pool, not two, for optimal performance.
  Using two packages would create two worker pools
- The important components are reused across both parts. Splitting would increase bundle size

### Differences from noble

Async methods are named as `hash.async`, not `hashAsync`.
Only two backends are shipped (`wasm` SIMD and `wasm_threads` Web Workers) with zero runtime dependencies
— there are no `js`, `stub`, `webcrypto`, `noble`, or public `runtime` exports.

Some functionality is intentionally omitted from `@awasm/noble`; use `@noble/hashes` or `@noble/ciphers` for:

- Hashes: `blake1` (`blake224`, `blake256`, `blake384`, `blake512`), `cshake`, `kmac`, `tuplehash`, `parallelhash`, `keccakprg`.
- Ciphers, MACs & PRGs: `aeskw`, `aeskwp`, `ff1`, `chacha8`, `chacha12`, `chacha20orig`, `salsa20`, `xsalsa20`, `secretbox` alias, standalone `cmac`/`ghash`/`polyval`/`poly1305`, `rngAesCtrDrbg128`/`256`, `rngChacha8`/`20`.

Behavioral notes:

- Option objects inspect own properties only (inherited `Object.prototype` properties are ignored).
- Internal hash state export/import helpers (`exportState`, `cleanState`, `prefixState`) are not exposed.
- `turboshake128`/`turboshake256`/`kt128`/`kt256` enforce RFC 9861 `dkLen >= 1` (and `D` in `0x01..0x7f` for TurboSHAKE); `blake2s`/`blake2b` fix `dkLen` at `create({ dkLen })` time.
- Raw xor stream ciphers (`chacha20`/`xchacha20`) use the same object API as other ciphers: `cipher(key, nonce).encrypt/decrypt` (matching `ctr` instead of separate xor-stream functions).
- `ofb` is available in `@awasm/noble` and is not present in `@noble/ciphers` exports.
- Ciphers do not expose a hash-like `.parallel(...)` API; instead, `wasm_threads` uses internal block batching/threading where the mode allows it (sequential modes like `cbc` cannot parallelize one message, while AEAD modes still accelerate their parallelizable encryption/authentication paths).

### Deno and Web Workers

While Node & Bun work properly, Deno requires manual stopping of web workers in wasm_threads
because it doesn't have `unref`:

```ts
import { sha256 } from '@awasm/noble/wasm_threads.js';

sha256(new Uint8Array([1, 2, 3]));
// will pause in Deno until this called:
import { WP } from '@awasm/noble/workers.js';
WP.stop();
```

## Speed

> `npm run benchmark`

Benchmarks measured on Apple M5.

Prefer `.chunks()` for multiple <1mb inputs; prefer streaming `.create().update()` or `.stream()` for >=1mb inputs.
KangarooTwelve (`kt128` / `kt256`) also parallelizes single large inputs across SIMD and worker threads like BLAKE3.

Online benchmark (BLAKE3 checksum calculator) is available on [the demo website hosted on Vercel](https://b3sum.vercel.app).

### wasm_threads

```
sha256 x 10 gib/sec
sha512 x 10.8 gib/sec
sha3_256 x 8.6 gib/sec
sha3_512 x 4.8 gib/sec
turboshake128 x 17.2 gib/sec
blake2b x 16 gib/sec
blake2s x 11.5 gib/sec
blake3 128x1mb x 16.6 gib/sec
blake3 1x1gb x 11.3 gib/sec
kt128 128x1mb x 13.2 gib/sec
kt128 1x1gb x 16.6 gib/sec
ripemd160 x 8.62 gib/sec
md5 x 11.6 gib/sec
sha1 x 11.1 gib/sec
# ciphers, input: 10mb, +threads
chacha20poly1305 x 5.07 gib/sec
aes-gcm-256 x 2.56 gib/sec
aes-gcm-siv-256 x 1.76 gib/sec
chacha20 x 7.17 gib/sec
aes-ecb-256 x 3.09 gib/sec
aes-cbc-256 x 303 mib/sec
aes-ctr-256 x 4.01 gib/sec
```

### wasm (no threads)

```
# Hashes 32b
sha256 146 ns
sha512 201 ns
sha3_256 233 ns
sha3_512 247 ns
turboshake128 148 ns
kt128 129 ns
blake2b 158 ns
blake2s 118 ns
blake3 107 ns
ripemd160 135 ns
md5 104 ns
sha1 95 ns

# Hashes 1mb
sha256 x 654 mib/sec
sha512 x 967 mib/sec
sha3_256 x 760 mib/sec
sha3_512 x 408 mib/sec
turboshake128 x 1.63 gib/sec
kt128 x 1.85 gib/sec
blake2b x 1.39 gib/sec
blake2s x 973 mib/sec
blake3 x 1.84 gib/sec
ripemd160 x 678 mib/sec
md5 x 837 mib/sec
sha1 x 1.28 gib/sec

# Ciphers 32b
chacha20poly1305 504 ns
aes-gcm-256 667 ns
aes-gcm-siv-256 1088 ns
chacha20 352 ns
aes-ecb-256 420 ns
aes-cbc-256 452 ns
aes-ctr-256 365 ns

# Ciphers 10mb
chacha20poly1305 x 1.19 gib/sec
aes-gcm-256 x 348 mib/sec
aes-gcm-siv-256 x 341 mib/sec
chacha20 x 1.67 gib/sec
aes-ecb-256 x 323 mib/sec
aes-cbc-256 x 314 mib/sec
aes-ctr-256 x 483 mib/sec
```

## License

The MIT License (MIT)

Copyright (c) 2026 Paul Miller [(https://paulmillr.com)](https://paulmillr.com)

See LICENSE file.
