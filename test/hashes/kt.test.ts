import {
  kt128 as nobleKt128,
  kt256 as nobleKt256,
  turboshake128 as nobleTs128,
  turboshake256 as nobleTs256,
} from '@noble/hashes/sha3-addons.js';
import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { PLATFORMS } from '../platforms.ts';
import { WP } from '../../src/workers.ts';

function pattern(len: number, seed = 0x9e3779b9): Uint8Array {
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

const BIG = pattern(11 * 1024 * 1024 + 8193, 0x1234567);

for (const k in PLATFORMS) {
  const { turboshake128, turboshake256, kt128, kt256 } = PLATFORMS[k];
  describe(`turboshake & kangarootwelve (${k})`, () => {
    should('turboshake128/256 match noble across sizes, D, XOF, chunks, parallel, stream', () => {
      const pairs = [
        ['turboshake128', turboshake128, nobleTs128],
        ['turboshake256', turboshake256, nobleTs256],
      ] as const;
      const sizes = [0, 1, 32, 133, 134, 135, 136, 137, 165, 166, 167, 168, 169, 1024, 10000];
      for (const [name, fn, ref] of pairs) {
        for (const sz of sizes) {
          const msg = BIG.subarray(0, sz);
          const exp = ref(msg);
          eql(fn(msg), exp, `${name}(${sz})`);
          eql(
            fn.chunks([msg.subarray(0, sz >> 1), msg.subarray(sz >> 1)]),
            exp,
            `${name}.chunks(${sz})`
          );
          eql(
            fn
              .create()
              .update(msg.subarray(0, sz >> 1))
              .update(msg.subarray(sz >> 1))
              .digest(),
            exp,
            `${name}.stream(${sz})`
          );
        }
        // Custom D values (0x01, 0x06, 0x07, 0x0b, 0x1f, 0x7f) and XOF
        for (const D of [0x01, 0x06, 0x07, 0x0b, 0x1f, 0x7f]) {
          const msg = BIG.subarray(0, 500);
          const exp = ref(msg, { D, dkLen: 200 });
          eql(fn(msg, { D, dkLen: 200 }), exp, `${name}(D=${D})`);
          eql(fn.chunks([msg.subarray(0, 173), msg.subarray(173)], { D, dkLen: 200 }), exp);
          const h = fn.create({ D }).update(msg.subarray(0, 173));
          const c = h.clone();
          eql(h.update(msg.subarray(173)).digest({ dkLen: 200 }), exp);
          const x1 = c.update(msg.subarray(173)).xof(73);
          const x2 = c.xof(127);
          eql(Uint8Array.from([...x1, ...x2]), exp);
          c.destroy();
          const batch = [BIG.subarray(0, 500), BIG.subarray(17, 517), BIG.subarray(33, 533)];
          eql(
            fn.parallel(batch, { D, dkLen: 200 }),
            batch.map((m) => ref(m, { D, dkLen: 200 }))
          );
        }
        // Validation
        throws(() => fn(new Uint8Array(0), { D: 0 }), RangeError);
        throws(() => fn(new Uint8Array(0), { D: 0x80 }), RangeError);
        throws(() => fn(new Uint8Array(0), { dkLen: 0 }), RangeError);
        throws(() => fn.create({ D: 0 }), RangeError);
        throws(() => fn.create({ dkLen: 0 }), RangeError);
      }
    });

    should(
      'kt128/kt256 match noble across SingleNode, tree, SIMD, and double-buffer boundaries',
      () => {
        const pairs = [
          ['kt128', kt128, nobleKt128],
          ['kt256', kt256, nobleKt256],
        ] as const;
        const sizes = [
          0,
          1,
          2,
          32,
          133,
          134,
          135,
          136,
          165,
          166,
          167,
          168,
          169,
          1024,
          8190,
          8191,
          8192,
          8193,
          8194,
          16382,
          16383,
          16384,
          16385,
          24575,
          24576,
          24577,
          32768,
          65536,
          131072 + 37,
        ];
        for (const [name, fn, ref] of pairs) {
          for (const sz of sizes) {
            const msg = BIG.subarray(0, sz);
            const exp = ref(msg);
            eql(fn(msg), exp, `${name}(${sz})`);
            const split = sz > 3 ? (sz * 3) >> 2 : 0;
            eql(
              fn.chunks([msg.subarray(0, split), msg.subarray(split)]),
              exp,
              `${name}.chunks(${sz})`
            );
            eql(
              fn.create().update(msg.subarray(0, split)).update(msg.subarray(split)).digest(),
              exp,
              `${name}.stream(${sz})`
            );
          }
        }
      }
    );

    should('kt128/kt256 large double-buffered (>5 MiB & >10 MiB) match noble', async () => {
      if (k === 'wasm_threads') {
        await WP.waitOnline();
        kt128(BIG.subarray(0, 65536));
        kt256(BIG.subarray(0, 65536));
        await WP.waitOnline();
      }
      const pairs = [
        ['kt128', kt128, nobleKt128],
        ['kt256', kt256, nobleKt256],
      ] as const;
      for (const [name, fn, ref] of pairs) {
        for (const sz of [6 * 1024 * 1024 + 137, BIG.length]) {
          const msg = BIG.subarray(0, sz);
          const exp = ref(msg);
          eql(fn(msg), exp, `${name}(${sz}) one-shot`);
          eql(
            fn
              .create()
              .update(msg.subarray(0, 8192))
              .update(msg.subarray(8192, 6 * 1024 * 1024))
              .update(msg.subarray(6 * 1024 * 1024))
              .digest(),
            exp,
            `${name}(${sz}) stream`
          );
        }
      }
    });

    should('kt128/kt256 personalization across chunk boundaries, cloning, and XOF', () => {
      const pairs = [
        ['kt128', kt128, nobleKt128],
        ['kt256', kt256, nobleKt256],
      ] as const;
      const cases = [
        { msgLen: 0, persLen: 0, dkLen: 32 },
        { msgLen: 10, persLen: 5, dkLen: 64 },
        { msgLen: 8190, persLen: 5, dkLen: 48 }, // S_0 splits personalization!
        { msgLen: 8191, persLen: 0, dkLen: 32 }, // exact 8192 SingleNode
        { msgLen: 8192, persLen: 0, dkLen: 32 }, // 8193 Tree with 1-byte leaf [0]
        { msgLen: 100, persLen: 9000, dkLen: 200 }, // personalization > 8192
        { msgLen: 20000, persLen: 10000, dkLen: 200 }, // both > 8192
      ];
      for (const [name, fn, ref] of pairs) {
        for (const c of cases) {
          const msg = BIG.subarray(0, c.msgLen);
          const pers = BIG.subarray(1000, 1000 + c.persLen);
          const exp = ref(msg, { personalization: pers, dkLen: c.dkLen });
          eql(
            fn(msg, { personalization: pers, dkLen: c.dkLen }),
            exp,
            `${name} one-shot ${JSON.stringify(c)}`
          );
          eql(
            fn.chunks([msg.subarray(0, c.msgLen >> 1), msg.subarray(c.msgLen >> 1)], {
              personalization: pers,
              dkLen: c.dkLen,
            }),
            exp,
            `${name} chunks ${JSON.stringify(c)}`
          );
          // Detach personalization & clone mid-stream
          const persCopy = pers.slice();
          const h = fn.create({ personalization: persCopy, dkLen: c.dkLen });
          h.update(msg.subarray(0, c.msgLen >> 1));
          persCopy.fill(0xff);
          const cl = h.clone();
          eql(
            h.update(msg.subarray(c.msgLen >> 1)).digest(),
            exp,
            `${name} stream ${JSON.stringify(c)}`
          );
          const x1 = cl.update(msg.subarray(c.msgLen >> 1)).xof(19);
          const x2 = cl.xof(c.dkLen - 19);
          eql(Uint8Array.from([...x1, ...x2]), exp, `${name} xof ${JSON.stringify(c)}`);
          cl.destroy();
        }
        throws(() => fn(new Uint8Array(0), { dkLen: 0 }), RangeError);
        throws(() => fn.create({ dkLen: 0 }), RangeError);
      }
    });

    should(
      'kt128/kt256 parallel matches per-message for small SingleNode and large Tree batches',
      () => {
        const pairs = [
          ['kt128', kt128, nobleKt128],
          ['kt256', kt256, nobleKt256],
        ] as const;
        const pers = Uint8Array.from([1, 2, 3, 4, 5]);
        for (const [name, fn, ref] of pairs) {
          for (const n of [1, 2, 3, 4, 5, 17]) {
            for (const sz of [0, 32, 168, 8191, 8192, 24576, 65536]) {
              const batch = Array.from({ length: n }, (_, i) => BIG.subarray(i * 19, i * 19 + sz));
              eql(
                fn.parallel(batch),
                batch.map((m) => ref(m)),
                `${name}.parallel(n=${n}, sz=${sz})`
              );
              eql(
                fn.parallel(batch, { personalization: pers, dkLen: 77 }),
                batch.map((m) => ref(m, { personalization: pers, dkLen: 77 })),
                `${name}.parallel(n=${n}, sz=${sz}, pers)`
              );
            }
          }
        }
      }
    );
  });
}

should.runWhen(import.meta.url);
