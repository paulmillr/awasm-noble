import { toWasm } from '@awasm/compiler/codegen.js';
import { exec } from '@awasm/compiler/js.js';
import { array, Module } from '@awasm/compiler/module.js';
import { chacha20, xchacha20 } from '@noble/ciphers/chacha.js';
import { xsalsa20poly1305 } from '@noble/ciphers/salsa.js';
import { blake2b, blake2s } from '@noble/hashes/blake2.js';
import { blake3 } from '@noble/hashes/blake3.js';
import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, strictEqual, throws } from 'node:assert';
import { createCipheriv, createHash } from 'node:crypto';
import { PCKS7 } from '../src/modules/ciphers.ts';
import { PLATFORMS, startTests } from './platforms.ts';

const bytes = (length: number, seed = 0) =>
  Uint8Array.from({ length }, (_, i) => (i * 7 + seed) % 251);
const key = bytes(32);
const iv = bytes(16);
const nonce = bytes(12);

for (const name in PLATFORMS) {
  const p = PLATFORMS[name];
  describe(`output correctness (${name})`, () => {
    should('parallel output can overwrite later messages and initialization bytes', () => {
      // Reverse the views so the very first write lands on the last message.
      const out = bytes(32 * 9 + 2);
      const lanes = Array.from({ length: 9 }, (_, i) => out.subarray(1 + i * 32, 33 + i * 32));
      const messages = lanes.slice().reverse();
      const expected = messages.map((m) =>
        Uint8Array.from(createHash('sha256').update(m).digest())
      );
      const result = p.sha256.parallel(messages, { out, outPos: 1 });
      eql(result, expected);
      eql(lanes, expected);

      const macKey = lanes[0];
      const mac = blake2s(iv, { key: macKey });
      const batch = lanes.map(() => iv);
      eql(
        p.blake2s.parallel(batch, { key: macKey, out: lanes }),
        lanes.map(() => mac)
      );
      const saved = out.slice();
      throws(
        () => p.sha256.parallel([iv, iv], { out: [lanes[1], out.subarray(2, 34)] }),
        RangeError
      );
      eql(out, saved);
    });

    should('BLAKE3 tree batches read every input before overwriting it', async () => {
      const first = bytes(65536, 1);
      const second = bytes(65536, 2);
      const context = second.subarray(17, 40);
      const expected = [first, second].map((m) => blake3(m, { context, dkLen: 65 }));
      const out = [second.subarray(1, 66), first.subarray(1, 66)];
      const result = await p.blake3.parallel.async([first, second], { context, dkLen: 65, out });
      strictEqual(result, out);
      eql(result, expected);
    });

    should('BLAKE2 digest length is fixed when initializing the stream', () => {
      const msg = bytes(257);
      for (const [hash, reference] of [
        [p.blake2b, blake2b],
        [p.blake2s, blake2s],
      ]) {
        const opts = { key, dkLen: 17 };
        const st = hash.create(opts).update(msg);
        const dst = bytes(32);
        for (const dkLen of [0, 16, 18, 32])
          throws(() => st.digest({ out: dst, dkLen }), RangeError);
        eql(dst, bytes(32));
        eql(st.digest(), reference(msg, opts));
      }
    });

    should('overlapping stream updates preserve unread input, tail and tag', () => {
      const msg = bytes(83);
      for (const mode of ['ctr', 'gcm']) {
        const n = mode === 'ctr' ? iv : nonce;
        const c = createCipheriv(`aes-256-${mode}`, key, n);
        const ct = Buffer.concat([c.update(msg), c.final()]);
        const tag = mode === 'gcm' ? Uint8Array.from((c as any).getAuthTag()) : undefined;
        for (const dir of ['encrypt', 'decrypt']) {
          const input = dir === 'encrypt' ? msg : ct;
          for (const shift of [-1, 0, 5]) {
            const st = p[mode](key, n)[dir].create();
            const work = new Uint8Array(100);
            const view = work.subarray(4, 4 + input.length - 7);
            view.set(input.subarray(7));
            const dst = work.subarray(4 + shift, 4 + shift + 80);
            eql(st.update(input.subarray(0, 7)).length, 0);
            const body = st.update(view, dst);
            strictEqual(body.buffer, work.buffer);
            const tail = st.finish(dir === 'decrypt' ? tag : undefined);
            eql(Buffer.concat([body, tail.data]), dir === 'encrypt' ? ct : Buffer.from(msg));
            eql(tail.tag, dir === 'encrypt' ? tag : undefined);
          }
        }
      }
    });

    should('XSalsa emits the first 32 payload bytes as soon as the block is complete', () => {
      const msg = bytes(97);
      const nonce24 = bytes(24);
      const expected = xsalsa20poly1305(key, nonce24).encrypt(msg);
      const st = p.xsalsa20poly1305(key, nonce24).encrypt.create();
      const first = st.update(msg.subarray(0, 32));
      eql(first, expected.subarray(16, 48));
      eql(st.update(new Uint8Array()).length, 0);
      const rest = st.update(msg.subarray(32));
      const tail = st.finish();
      eql(Buffer.concat([tail.tag, first, rest, tail.data]), Buffer.from(expected));
    });

    should('raw ChaCha stream limits count buffered bytes and survive cloning', () => {
      const msg = bytes(128);
      for (const [alg, reference] of [
        ['chacha20', chacha20],
        ['xchacha20', xchacha20],
      ] as const) {
        const n = bytes(p[alg].nonceLength);
        for (const dir of ['encrypt', 'decrypt']) {
          const opts = { counter: 0xfffffffd };
          const expected = reference(key, n, msg, undefined, opts.counter);
          const st = p[alg](key, n, opts)[dir].create();
          const head = st.update(msg.subarray(0, 65));
          opts.counter = 0;
          const reused = p[alg](key, n)[dir].create();
          for (const copy of [st, st.clone(), st._cloneInto(reused)]) {
            throws(() => copy.update(bytes(64)), /counter overflow/);
            const tail = copy.update(msg.subarray(65));
            throws(() => copy.update(bytes(1)), /counter overflow/);
            eql(Buffer.concat([head, tail, copy.finish().data]), Buffer.from(expected));
          }
        }
      }
    });

    for (const mode of ['cbc', 'ecb']) {
      const args = mode === 'cbc' ? [key, iv] : [key];
      should(`${mode} rejects truncated ciphertext even when the missing byte was zero`, () => {
        // Both Node-generated ciphertexts end in 00 and have valid padding if zero-extended.
        const msg = bytes(15);
        msg.set(mode === 'cbc' ? [79, 2] : [14, 0]);
        const c = createCipheriv(`aes-256-${mode}`, key, mode === 'cbc' ? iv : null);
        const ct = Buffer.concat([c.update(msg), c.final()]);
        eql(ct[15], 0);
        const st = p[mode](...args).decrypt.create();
        st.update(ct.subarray(0, 15));
        throws(() => st.finish(), /multiple of 16/);
      });

      should(`${mode} clones keep direction and can split unpadded blocks across updates`, () => {
        const msg = bytes(64);
        const c = createCipheriv(`aes-256-${mode}`, key, mode === 'cbc' ? iv : null);
        c.setAutoPadding(false);
        const ct = Buffer.concat([c.update(msg), c.final()]);
        const st = p[mode](...args, { disablePadding: true }).encrypt.create();
        const head = st.update(msg.subarray(0, 19));
        const reused = st._cloneInto(p[mode](...args).decrypt.create());
        for (const copy of [st, reused]) {
          const body = copy.update(msg.subarray(19));
          eql(Buffer.concat([head, body, copy.finish().data]), ct);
        }
      });
    }
  });
}

should('PKCS#7 padding stays within the final block at the end of WASM memory', () => {
  // Put the buffer alone in one page so no adjacent segment can hide a stray access.
  const pad = new Module('pad').mem('buffer', array('u32', {}, 4096, 4)).use(PCKS7());
  const m = exec(toWasm(pad, { useSIMD: true }));
  const buf = m.segments.buffer;
  for (let n = 1; n <= 16; n++) {
    buf.fill(0xa5, buf.length - 17);
    eql(m.addPadding(buf.length - n, n % 16, 16), n === 16 ? 1 : 0);
    eql(buf[buf.length - n - 1], 0xa5);
    eql(buf.slice(-n), new Uint8Array(n).fill(n));
  }
});

startTests(import.meta.url);
