import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, rejects, strictEqual } from 'node:assert';
import { Worker } from 'node:worker_threads';
import { mkHashStub } from '../../src/hashes-abstract.ts';
import { blake3 as def_blake3 } from '../../src/hashes.ts';
import * as noble from '../../src/noble.ts';
import * as wasm from '../../src/targets/wasm/index.ts';
import * as webcrypto from '../../src/webcrypto.ts';
import { concatBytes } from '../../src/utils.ts';
import { PLATFORMS, startTests } from '../platforms.ts';

const bytes = (len: number, seed = 1) =>
  Uint8Array.from({ length: len }, (_, i) => (i * 17 + seed) & 255);

const readableFromChunks = (
  chunks: readonly unknown[],
  opts: {
    delayMs?: number;
    errorAt?: number;
    error?: unknown;
    onPull?: (idx: number) => void;
    onCancel?: (reason: unknown) => void;
    highWaterMark?: number;
  } = {}
): ReadableStream<Uint8Array> => {
  let idx = 0;
  return new ReadableStream<Uint8Array>(
    {
      async pull(controller) {
        opts.onPull?.(idx);
        if (opts.delayMs !== undefined) {
          await new Promise((resolve) => setTimeout(resolve, opts.delayMs));
        }
        if (opts.errorAt !== undefined && idx === opts.errorAt) {
          controller.error(opts.error ?? new Error('stream boom'));
          return;
        }
        if (idx >= chunks.length) {
          controller.close();
          return;
        }
        controller.enqueue(chunks[idx++] as Uint8Array);
      },
      cancel(reason) {
        opts.onCancel?.(reason);
      },
    },
    opts.highWaterMark !== undefined ? { highWaterMark: opts.highWaterMark } : undefined
  );
};

async function* asyncGenFromChunks(
  chunks: readonly unknown[],
  opts: {
    delayMs?: number;
    errorAt?: number;
    error?: unknown;
    onFinally?: () => void;
    onChunk?: (idx: number) => void;
  } = {}
): AsyncGenerator<Uint8Array> {
  try {
    for (let i = 0; i < chunks.length; i++) {
      opts.onChunk?.(i);
      if (opts.delayMs !== undefined) {
        await new Promise((resolve) => setTimeout(resolve, opts.delayMs));
      }
      if (opts.errorAt !== undefined && i === opts.errorAt) {
        throw opts.error ?? new Error('iterable boom');
      }
      yield chunks[i] as Uint8Array;
    }
    if (opts.errorAt !== undefined && opts.errorAt === chunks.length) {
      throw opts.error ?? new Error('iterable boom');
    }
  } finally {
    opts.onFinally?.();
  }
}

const platforms = { ...PLATFORMS, noble } as Record<string, any>;

for (const platformName in platforms) {
  const p = platforms[platformName];
  describe(`hash stream (${platformName})`, () => {
    should(
      'ReadableStream matches one-shot and manual incremental across hash families',
      async () => {
        const empty = new Uint8Array(0);
        for (const hash of [
          p.md5,
          p.ripemd160,
          p.sha1,
          p.sha224,
          p.sha256,
          p.sha384,
          p.sha512,
          p.sha512_224,
          p.sha512_256,
          p.sha3_224,
          p.sha3_256,
          p.sha3_384,
          p.sha3_512,
          p.keccak_256,
          p.shake128,
          p.shake256,
          p.blake224,
          p.blake256,
          p.blake384,
          p.blake512,
          p.blake2s,
          p.blake2b,
          p.blake3,
        ]) {
          const sizes = [
            0,
            1,
            hash.blockLen - 1,
            hash.blockLen,
            hash.blockLen + 1,
            hash.blockLen * 3 + 7,
          ];
          for (const size of sizes) {
            const msg = bytes(size, size + 3);
            const expected = hash(msg);
            const parts =
              size === 0
                ? []
                : [
                    empty,
                    msg.subarray(0, 1),
                    empty,
                    msg.subarray(1, Math.min(size, hash.blockLen)),
                    msg.subarray(Math.min(size, hash.blockLen)),
                    empty,
                  ];
            const manual = hash.create();
            for (const part of parts) manual.update(part);
            eql(manual.digest(), expected);

            const rs = readableFromChunks(parts);
            eql(await hash.stream(rs), expected);
            strictEqual(rs.locked, false);

            eql(await hash.stream(asyncGenFromChunks(parts)), expected);
          }
        }
      }
    );

    should('Blob.stream(), Response.body, subarrays, and reader-only streams work', async () => {
      const backing = bytes(5000, 11);
      const slice = backing.subarray(7, 4321);
      const expected = p.blake3(slice);

      eql(await p.blake3.stream(new Blob([slice]).stream()), expected);
      const resBody = new Response(slice).body!;
      eql(await p.blake3.stream(resBody), expected);

      // Subarray chunks with unaligned byteOffset
      const chunks = [
        backing.subarray(7, 8),
        backing.subarray(8, 71),
        backing.subarray(71, 1031),
        backing.subarray(1031, 4321),
      ];
      eql(await p.blake3.stream(readableFromChunks(chunks)), expected);

      // Reader-only ReadableStream-like object (without Symbol.asyncIterator, e.g. older Safari)
      let i = 0;
      let released = false;
      const readerOnly = {
        getReader() {
          return {
            async read() {
              if (i >= chunks.length) return { value: undefined, done: true };
              return { value: chunks[i++], done: false };
            },
            async cancel() {},
            releaseLock() {
              released = true;
            },
          };
        },
      } as unknown as ReadableStream<Uint8Array>;
      eql(await p.blake3.stream(readerOnly), expected);
      strictEqual(released, true);
    });

    should('BLAKE3 large multi-chunk stream is chunk-boundary independent', async () => {
      const large = bytes(300_000, 42);
      const expected = p.blake3(large);
      for (const chunkSize of [13, 1024, 4096, 65536]) {
        const chunks: Uint8Array[] = [];
        for (let pos = 0; pos < large.length; pos += chunkSize) {
          chunks.push(large.subarray(pos, Math.min(pos + chunkSize, large.length)));
        }
        eql(await p.blake3.stream(readableFromChunks(chunks)), expected);
      }
    });

    should('reused mutable chunk buffer across reads produces exact digest', async () => {
      const full = bytes(4096, 7);
      const expected = p.sha256(full);
      const shared = new Uint8Array(64);
      let pos = 0;
      const rs = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (pos >= full.length) {
            controller.close();
            return;
          }
          const take = Math.min(shared.length, full.length - pos);
          shared.set(full.subarray(pos, pos + take));
          pos += take;
          controller.enqueue(shared.subarray(0, take));
        },
      });
      eql(await p.sha256.stream(rs), expected);
    });

    should('concurrent interleaved stream hashes do not corrupt shared state', async () => {
      const m1 = bytes(5000, 1);
      const m2 = bytes(5000, 2);
      const m3 = bytes(5000, 3);
      const split = (m: Uint8Array, step: number) => {
        const out: Uint8Array[] = [];
        for (let i = 0; i < m.length; i += step) out.push(m.subarray(i, i + step));
        return out;
      };
      const [r1, r2, r3] = await Promise.all([
        p.blake3.stream(readableFromChunks(split(m1, 333), { delayMs: 1 })),
        p.blake3.stream(readableFromChunks(split(m2, 517), { delayMs: 2 })),
        p.sha256.stream(asyncGenFromChunks(split(m3, 257), { delayMs: 1 })),
      ]);
      eql(r1, p.blake3(m1));
      eql(r2, p.blake3(m2));
      eql(r3, p.sha256(m3));
    });

    should('honors hash options and OutputOpts (out, outPos, dkLen)', async () => {
      const msg = bytes(777, 19);
      const parts = [msg.subarray(0, 123), msg.subarray(123, 456), msg.subarray(456)];

      // BLAKE3 keyed, context, XOF dkLen, out/outPos
      const b3Key = bytes(32, 31);
      eql(
        await p.blake3.stream(readableFromChunks(parts), { key: b3Key, dkLen: 48 }),
        p.blake3(msg, { key: b3Key, dkLen: 48 })
      );
      const ctx = bytes(20, 32);
      eql(
        await p.blake3.stream(readableFromChunks(parts), { context: ctx, dkLen: 40 }),
        p.blake3(msg, { context: ctx, dkLen: 40 })
      );
      const b3Out = new Uint8Array(60).fill(0xaa);
      const b3Res = await p.blake3.stream(readableFromChunks(parts), {
        out: b3Out,
        outPos: 5,
        dkLen: 48,
      });
      strictEqual(b3Res, b3Out);
      eql(b3Out.subarray(0, 5), new Uint8Array(5).fill(0xaa));
      eql(b3Out.subarray(5, 53), p.blake3(msg, { dkLen: 48 }));
      eql(b3Out.subarray(53), new Uint8Array(7).fill(0xaa));

      // BLAKE2s with key, salt, personalization, dkLen, out/outPos
      const b2Opts = {
        dkLen: 17,
        key: bytes(17, 5),
        salt: bytes(8, 6),
        personalization: bytes(8, 7),
      };
      const b2Out = new Uint8Array(30);
      const b2Res = await p.blake2s.stream(readableFromChunks(parts), {
        ...b2Opts,
        out: b2Out,
        outPos: 3,
      });
      strictEqual(b2Res, b2Out);
      eql(b2Out.subarray(3, 20), p.blake2s(msg, b2Opts));

      // Fixed hash with short dkLen + outPos
      const shaOut = new Uint8Array(24);
      await p.sha256.stream(readableFromChunks(parts), { dkLen: 16, out: shaOut, outPos: 4 });
      eql(shaOut.subarray(4, 20), p.sha256(msg).subarray(0, 16));

      // SHAKE256 XOF
      eql(
        await p.shake256.stream(readableFromChunks(parts), { dkLen: 77 }),
        p.shake256(msg, { dkLen: 77 })
      );

      // BLAKE1 salt
      const salt = bytes(16, 44);
      eql(await p.blake256.stream(readableFromChunks(parts), { salt }), p.blake256(msg, { salt }));

      // MACs
      const key32 = bytes(32, 51);
      const key16 = bytes(16, 52);
      if (platformName === 'noble') {
        await rejects(
          p.poly1305.stream(readableFromChunks(parts), key32),
          /streaming is not supported/
        );
        await rejects(
          p.cmac.stream(readableFromChunks(parts), key16),
          /streaming is not supported/
        );
        await rejects(
          p.ghash.stream(readableFromChunks(parts), key16),
          /streaming is not supported/
        );
        await rejects(
          p.polyval.stream(readableFromChunks(parts), key16),
          /streaming is not supported/
        );
      } else {
        eql(await p.poly1305.stream(readableFromChunks(parts), key32), p.poly1305(msg, key32));
        eql(
          await p.poly1305.stream(readableFromChunks(parts), { key: key32 }),
          p.poly1305(msg, { key: key32 })
        );
        eql(await p.cmac.stream(readableFromChunks(parts), key16), p.cmac(msg, key16));
        eql(await p.ghash.stream(readableFromChunks(parts), key16), p.ghash(msg, key16));
        eql(await p.polyval.stream(readableFromChunks(parts), key16), p.polyval(msg, key16));
      }
    });

    should('propagates stream errors, cleans up, and leaves output untouched', async () => {
      const boom = new Error('disk read failed');
      const out = new Uint8Array(32).fill(0x5a);
      const rs = readableFromChunks([bytes(100, 1), bytes(100, 2)], { errorAt: 1, error: boom });
      await rejects(p.blake3.stream(rs, { out }), (err) => err === boom);
      strictEqual(rs.locked, false);
      eql(out, new Uint8Array(32).fill(0x5a));

      let finallyCalled = false;
      const it = asyncGenFromChunks([bytes(100, 1), bytes(100, 2)], {
        errorAt: 1,
        error: boom,
        onFinally: () => {
          finallyCalled = true;
        },
      });
      await rejects(p.blake3.stream(it, { out }), (err) => err === boom);
      strictEqual(finallyCalled, true);
      eql(out, new Uint8Array(32).fill(0x5a));
    });

    should('rejects invalid input, options, and non-Uint8Array chunks cleanly', async () => {
      for (const bad of [null, undefined, 123, 'abc', new Uint8Array(4), {}]) {
        await rejects(p.blake3.stream(bad as any), TypeError);
      }

      // Invalid options fail fast before pulling from stream
      let pulls = 0;
      const makeTracked = () =>
        readableFromChunks([bytes(16, 1)], {
          highWaterMark: 0,
          onPull: () => {
            pulls++;
          },
        });
      await rejects(p.sha256.stream(makeTracked(), { dkLen: 64 }), RangeError);
      await rejects(p.sha256.stream(makeTracked(), { out: new Uint8Array(10) }), RangeError);
      await rejects(p.sha256.stream(makeTracked(), { outPos: 1 }), RangeError);
      await rejects(p.sha256.stream(makeTracked(), { signal: {} as any }), TypeError);
      await rejects(p.sha256.stream(makeTracked(), { signal: null as any }), TypeError);
      strictEqual(pulls, 0);

      // Non-Uint8Array chunk cancels ReadableStream and closes AsyncIterable
      for (const badChunk of ['not bytes', 42, null, new ArrayBuffer(8), new Uint32Array(2)]) {
        let cancelled = false;
        const rs = readableFromChunks([bytes(10, 1), badChunk], {
          onCancel: () => {
            cancelled = true;
          },
        });
        await rejects(p.blake3.stream(rs), TypeError);
        strictEqual(cancelled, true);
        strictEqual(rs.locked, false);

        let iterClosed = false;
        const it = asyncGenFromChunks([bytes(10, 1), badChunk], {
          onFinally: () => {
            iterClosed = true;
          },
        });
        await rejects(p.blake3.stream(it), TypeError);
        strictEqual(iterClosed, true);
      }

      // Already-locked ReadableStream rejects cleanly
      const locked = readableFromChunks([bytes(10, 1)]);
      const reader = locked.getReader();
      await rejects(p.blake3.stream(locked), TypeError);
      reader.releaseLock();
    });

    should('supports AbortSignal (pre-aborted, mid-stream, and stalled read)', async () => {
      // 1. Already aborted before start
      const preAc = new AbortController();
      const customReason = new Error('user cancelled');
      preAc.abort(customReason);
      let prePulls = 0;
      const preRs = readableFromChunks([bytes(32, 1)], {
        highWaterMark: 0,
        onPull: () => {
          prePulls++;
        },
      });
      await rejects(
        p.blake3.stream(preRs, { signal: preAc.signal }),
        (err) => err === customReason
      );
      strictEqual(prePulls, 0);
      strictEqual(preRs.locked, false);

      // Default AbortError reason when abort() called without args
      const defaultAc = new AbortController();
      defaultAc.abort();
      await rejects(
        p.blake3.stream(readableFromChunks([bytes(32, 1)]), { signal: defaultAc.signal }),
        (err: any) => err?.name === 'AbortError'
      );

      // 2. Abort mid-stream (ReadableStream)
      const midAc = new AbortController();
      let cancelReason: unknown;
      const out = new Uint8Array(32).fill(0x33);
      const midRs = readableFromChunks([bytes(64, 1), bytes(64, 2), bytes(64, 3)], {
        highWaterMark: 0,
        onPull: (idx) => {
          if (idx === 1) midAc.abort(customReason);
        },
        onCancel: (r) => {
          cancelReason = r;
        },
      });
      await rejects(
        p.blake3.stream(midRs, { signal: midAc.signal, out }),
        (err) => err === customReason
      );
      strictEqual(cancelReason, customReason);
      strictEqual(midRs.locked, false);
      eql(out, new Uint8Array(32).fill(0x33));

      // 3. Abort mid-stream (AsyncIterable)
      const itAc = new AbortController();
      let itFinally = false;
      const midIt = asyncGenFromChunks([bytes(64, 1), bytes(64, 2), bytes(64, 3)], {
        onChunk: (idx) => {
          if (idx === 1) itAc.abort(customReason);
        },
        onFinally: () => {
          itFinally = true;
        },
      });
      await rejects(p.blake3.stream(midIt, { signal: itAc.signal }), (err) => err === customReason);
      strictEqual(itFinally, true);

      // 4. Abort while reader.read() is pending on a stalled ReadableStream
      const stallAc = new AbortController();
      let stallCancelReason: unknown;
      let stallPullCount = 0;
      const stalledRs = new ReadableStream<Uint8Array>({
        pull(controller) {
          stallPullCount++;
          if (stallPullCount === 1) {
            controller.enqueue(bytes(32, 9));
            return;
          }
          return new Promise<void>(() => {});
        },
        cancel(reason) {
          stallCancelReason = reason;
        },
      });
      const stallPromise = p.blake3.stream(stalledRs, { signal: stallAc.signal });
      setTimeout(() => stallAc.abort(customReason), 10);
      await rejects(stallPromise, (err) => err === customReason);
      strictEqual(stallCancelReason, customReason);
      strictEqual(stalledRs.locked, false);

      // 5. Abort while iterator.next() is pending on a stalled AsyncIterable
      const stallItAc = new AbortController();
      let stallReturnCalled = false;
      let yieldCount = 0;
      const stalledIterable: AsyncIterable<Uint8Array> = {
        [Symbol.asyncIterator]() {
          return {
            next() {
              yieldCount++;
              if (yieldCount === 1) return Promise.resolve({ value: bytes(32, 9), done: false });
              return new Promise(() => {});
            },
            return() {
              stallReturnCalled = true;
              return Promise.resolve({ value: undefined, done: true });
            },
          };
        },
      };
      const stallItPromise = p.blake3.stream(stalledIterable, { signal: stallItAc.signal });
      setTimeout(() => stallItAc.abort(customReason), 10);
      await rejects(stallItPromise, (err) => err === customReason);
      strictEqual(stallReturnCalled, true);

      // 6. Listener cleanup: aborting after completion is a no-op
      const doneAc = new AbortController();
      const msg = bytes(128, 7);
      eql(
        await p.blake3.stream(readableFromChunks([msg]), { signal: doneAc.signal }),
        p.blake3(msg)
      );
      doneAc.abort(customReason);
    });

    should('respects backpressure and pulls chunks sequentially', async () => {
      const chunks = [bytes(64, 1), bytes(64, 2), bytes(64, 3), bytes(64, 4)];
      let maxPullsAhead = 0;
      let pulled = 0;
      let enqueued = 0;
      const rs = new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            pulled++;
            maxPullsAhead = Math.max(maxPullsAhead, pulled - enqueued);
            if (enqueued >= chunks.length) {
              controller.close();
              return;
            }
            controller.enqueue(chunks[enqueued++]);
          },
        },
        { highWaterMark: 0 }
      );
      const digest = await p.blake3.stream(rs);
      eql(digest, p.blake3(concatBytes(...chunks)));
      strictEqual(maxPullsAhead, 1);
    });
  });
}

describe('hash stream (webcrypto & stub)', () => {
  should('webcrypto rejects stream() with streaming is not supported', async () => {
    const rs = readableFromChunks([bytes(32, 1)]);
    await rejects(webcrypto.sha256.stream(rs), /streaming is not supported/);
    strictEqual(rs.locked, false);
  });

  should('stub forwards stream() to installed implementation', async () => {
    const msg = bytes(333, 5);
    const parts = [msg.subarray(0, 100), msg.subarray(100)];
    const stub = mkHashStub(def_blake3);
    await rejects(stub.stream(readableFromChunks(parts)), /implementation not installed/);
    stub.install(wasm.blake3);
    eql(await stub.stream(readableFromChunks(parts)), wasm.blake3(msg));
    stub.install(noble.blake3);
    eql(await stub.stream(readableFromChunks(parts)), noble.blake3(msg));
  });

  should.serial('ignores inherited Object.prototype.signal', async () => {
    const msg = bytes(64, 13);
    const ac = new AbortController();
    ac.abort(new Error('inherited abort'));
    const previous = Object.getOwnPropertyDescriptor(Object.prototype, 'signal');
    Object.defineProperty(Object.prototype, 'signal', {
      configurable: true,
      enumerable: true,
      writable: true,
      value: ac.signal,
    });
    try {
      eql(await wasm.blake3.stream(new Blob([msg]).stream(), {}), wasm.blake3(msg));
    } finally {
      if (previous) Object.defineProperty(Object.prototype, 'signal', previous);
      else delete (Object.prototype as { signal?: AbortSignal }).signal;
    }
  });

  should('single-threaded WASM blake3.stream works inside a Worker', async () => {
    const msg = bytes(8192, 27);
    const expected = wasm.blake3(msg);
    const wasmUrl = new URL('../../wasm.js', import.meta.url).href;
    const digest = await new Promise<Uint8Array>((resolve, reject) => {
      const worker = new Worker(
        `
        import { parentPort, workerData } from 'node:worker_threads';
        const { blake3 } = await import(workerData.wasmUrl);
        const out = await blake3.stream(new Blob([workerData.msg]).stream());
        parentPort.postMessage(out);
        `,
        { eval: true, workerData: { wasmUrl, msg } }
      );
      worker.once('message', (data) => resolve(new Uint8Array(data)));
      worker.once('error', reject);
      worker.once('exit', (code) => {
        if (code !== 0) reject(new Error(`worker exited with code ${code}`));
      });
    });
    eql(digest, expected);
  });
});

startTests(import.meta.url);
