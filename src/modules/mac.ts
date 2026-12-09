/**
 * Core MAC logic for Ghash, Polyval, Poly1305.
 * The file is not used in end-user code. Instead, it's used by awasm-compiler
 * to generate different build targets (wasm, wasm_threads, js, runtime).
 * @module
 */
import type {
  ArraySpec,
  FnRegistry,
  GetOps,
  MemorySurface,
  ScalarSpec,
  Scope,
  Segs,
  StructSpec,
  Val,
} from '@awasm/compiler/module.js';
import { array, Module, struct } from '@awasm/compiler/module.js';
import type { TypeName } from '@awasm/compiler/types.js';
import { bswap, CHUNKS, getLanes, MIN_PER_THREAD, readMSG } from './utils.ts';

// CMAC is a "mac-like" module, but implemented alongside AES primitives.
// export { genCmac } from './ciphers.ts';

// 2-tier GHASH/POLYVAL table sizes:
// - Small tier (<= 32 blocks / 512 B): 2 x 16 = 32 entries (512 B) 4-bit Shoup.
// - Bulk tier (> 32 blocks / 512 B): 16 x 256 = 4096 entries (64 KB) M8 (0 reductions/block).
export const GHASH_SMALL_ENTRIES = 32;
export const GHASH_QM8_ENTRIES = 4096;
export const GHASH_BIG_THRESHOLD = 32;
export const GHASH_PAR_CHUNK = 4096;
export const GHASH_PAR_MAX_CHUNKS = 256;
export type U32x4Row = ArraySpec<ScalarSpec<'u32', unknown>, readonly [4]>;
export type U32x4RowMem = MemorySurface<{ buf: U32x4Row }>['buf'];
export type U32x4ScalarMem = MemorySurface<{ buf: ScalarSpec<'u32x4', unknown> }>['buf'];
export type U32ScalarMem = MemorySurface<{ buf: ScalarSpec<'u32', unknown> }>['buf'];
export type U32x4VecTable = ArraySpec<ScalarSpec<'u32x4', unknown>, readonly [number]>;
export type U32x4VecTableMem = MemorySurface<{ buf: U32x4VecTable }>['buf'];

export const ghashState = () => struct({ y: 'u32x4', h: array('u32', {}, 4), mode: 'u32' });
export const ghashTableSpec = () =>
  struct({
    mode: 'u32',
    data: array('u32x4', {}, GHASH_QM8_ENTRIES),
    partials: array('u32x4', {}, GHASH_PAR_MAX_CHUNKS),
  });

const mkVec32x4 = (
  u32x4: GetOps<'u32x4'>,
  a: Val<'u32'>,
  b: Val<'u32'>,
  c: Val<'u32'>,
  d: Val<'u32'>
) => u32x4.replaceLane(u32x4.replaceLane(u32x4.replaceLane(u32x4.splat(a), 1, b), 2, c), 3, d);

// NIST SP 800-38D §6.3 doubling in BE-word order: right-shift 128-bit state by 1 and XOR 0xe1<<24 when low bit is 1.
const ghashMul2 = (
  u32: GetOps<'u32'>,
  h0: Val<'u32'>,
  h1: Val<'u32'>,
  h2: Val<'u32'>,
  h3: Val<'u32'>
): [Val<'u32'>, Val<'u32'>, Val<'u32'>, Val<'u32'>] => {
  const m = u32.sub(u32.const(0), u32.and(h3, u32.const(1)));
  const nh3 = u32.or(u32.shr(h3, 1), u32.shl(h2, 31));
  const nh2 = u32.or(u32.shr(h2, 1), u32.shl(h1, 31));
  const nh1 = u32.or(u32.shr(h1, 1), u32.shl(h0, 31));
  const nh0 = u32.xor(u32.shr(h0, 1), u32.and(u32.const(0xe1000000), m));
  return [nh0, nh1, nh2, nh3];
};

// Load GHASH or POLYVAL key H from raw memory words into BE-word GHASH order [h0, h1, h2, h3].
const ghashLoadKeyBE = (
  u32: GetOps<'u32'>,
  h: Pick<U32x4RowMem, 'get'>,
  mode: 'ghash' | 'polyval'
): [Val<'u32'>, Val<'u32'>, Val<'u32'>, Val<'u32'>] => {
  const [w0, w1, w2, w3] = h.get();
  if (mode === 'polyval') {
    // RFC 8452 Appendix A: POLYVAL H maps to mulX_GHASH(ByteReverse(H)).
    // ByteReverse of LE words [w0,w1,w2,w3] in BE-word order is [w3,w2,w1,w0].
    return ghashMul2(u32, w3, w2, w1, w0);
  }
  return [bswap(u32, w0), bswap(u32, w1), bswap(u32, w2), bswap(u32, w3)];
};

// Branchless binary-tree table build: fills `tables` consecutive `bits`-wide subtables of u32x4.
// When `rawOut=true`, stores entries directly in raw output byte order (for 16-table M8).
const ghashFillTables = (
  f: Pick<Scope, 'types' | 'doN'>,
  h: Pick<U32x4RowMem, 'get'>,
  table: Pick<U32x4VecTableMem, symbol | number>,
  mode: 'ghash' | 'polyval',
  tables: number,
  bits: number,
  rawOut = false
) => {
  const { u32, u32x4 } = f.types;
  const n = 1 << bits;
  const toStore = (v: Val<'u32x4'>) => (rawOut ? ghashOutVec(f, v, mode) : v);
  if (tables === 16 && bits === 8) {
    // Runtime outer loop over 16 byte tables keeps code size tiny while binary-tree fill
    // builds all 4096 entries in ~4096 v128.xors (vs 32,768 scalar bit-tests).
    const [ih0, ih1, ih2, ih3] = ghashLoadKeyBE(u32, h, mode);
    f.doN([ih0, ih1, ih2, ih3], u32.const(16), (t, h0, h1, h2, h3) => {
      const off = u32.shl(t, 8);
      table[off].set(u32x4.const(0));
      let c0 = h0;
      let c1 = h1;
      let c2 = h2;
      let c3 = h3;
      for (let bit = 128; bit >= 1; bit >>>= 1) {
        table[u32.add(off, u32.const(bit))].set(toStore(mkVec32x4(u32x4, c0, c1, c2, c3)));
        [c0, c1, c2, c3] = ghashMul2(u32, c0, c1, c2, c3);
      }
      for (let i = 2; i < 256; i <<= 1) {
        const bi = u32.add(off, u32.const(i));
        const base = table[bi].get();
        if (i <= 4) {
          for (let j = 1; j < i; j++)
            table[u32.add(bi, u32.const(j))].set(
              u32x4.xor(base, table[u32.add(off, u32.const(j))].get())
            );
        } else {
          f.doN([], u32.const(i - 1), (k) => {
            const j = u32.add(k, u32.const(1));
            table[u32.add(bi, j)].set(u32x4.xor(base, table[u32.add(off, j)].get()));
            return [];
          });
        }
      }
      return [c0, c1, c2, c3];
    });
    return;
  }
  let [h0, h1, h2, h3] = ghashLoadKeyBE(u32, h, mode);
  for (let t = 0; t < tables; t++) {
    const off = t * n;
    table[off].set(u32x4.const(0));
    // Single-bit basis entries: bit (n/2) is x^0 in GHASH bit-reflected order.
    for (let bit = n >>> 1; bit >= 1; bit >>>= 1) {
      table[off + bit].set(toStore(mkVec32x4(u32x4, h0, h1, h2, h3)));
      [h0, h1, h2, h3] = ghashMul2(u32, h0, h1, h2, h3);
    }
    // Linear combinations: T[off + i + j] = T[off + i] ^ T[off + j].
    for (let i = 2; i < n; i <<= 1) {
      const bi = off + i;
      const base = table[bi].get();
      for (let j = 1; j < i; j++) table[bi + j].set(u32x4.xor(base, table[off + j].get()));
    }
  }
};

export const ghashResetTable = (
  f: Pick<Scope, 'types' | 'ifElse'>,
  tableMode: U32ScalarMem,
  table: Pick<U32x4VecTableMem, 'as8'>
) => {
  const { u32 } = f.types;
  const m = tableMode.get();
  f.ifElse(u32.ne(m, u32.const(0)), [], () => {
    tableMode.set(u32.const(0));
    const bytes = u32.select(
      u32.eq(m, u32.const(1)),
      u32.const(GHASH_SMALL_ENTRIES * 16),
      u32.const(GHASH_QM8_ENTRIES * 16)
    );
    table.as8().range(0, bytes).fill(0);
  });
};

// Convert BE-word accumulator y into raw output byte order (GHASH BE or POLYVAL LE).
export const ghashOutVec = (
  f: Pick<Scope, 'types'>,
  y: Val<'u32x4'>,
  mode: 'ghash' | 'polyval'
): Val<'u32x4'> => {
  const { u32x4 } = f.types;
  return mode === 'polyval' ? u32x4.shuffleLanes(y, y, [3, 2, 1, 0]) : u32x4.swapEndianness(y);
};

// 2-tier GHASH / POLYVAL block processor:
// lazily builds 512B 4-bit Shoup for <= 32 blocks or 16KB Quarter-M8 for > 32 blocks.
export const ghashBlocks2Tier = (
  f: Pick<Scope, 'types' | 'flags' | 'doN' | 'doN1' | 'ifElse' | 'getTypeGeneric'>,
  blocks: Val<'u32'>,
  buffer: Pick<U32x4VecTableMem, symbol>,
  y: U32x4ScalarMem,
  h: Pick<U32x4RowMem, 'get'>,
  table: Pick<U32x4VecTableMem, symbol | number>,
  tableMode: U32ScalarMem,
  mode: 'ghash' | 'polyval',
  clear = false,
  m8Run?: (blocks: Val<'u32'>, yRaw0: Val<'u32x4'>) => Val<'u32x4'>
) => {
  const { u32, u32x4, u8x16 } = f.types;
  f.ifElse(u32.ne(blocks, u32.const(0)), [], () => {
    const need = u32.select(
      u32.gt(blocks, u32.const(GHASH_BIG_THRESHOLD)),
      u32.const(2),
      u32.const(1)
    );
    const curMode = tableMode.get();
    f.ifElse(u32.lt(curMode, need), [], () => {
      f.ifElse(
        u32.eq(need, u32.const(2)),
        [],
        () => {
          ghashFillTables(f, h, table, mode, 16, 8, true);
          tableMode.set(u32.const(2));
        },
        () => {
          ghashFillTables(f, h, table, mode, 2, 4, false);
          tableMode.set(u32.const(1));
        }
      );
    });
    const zero = u32x4.const(0);
    const zero8 = u8x16.const(0);
    const toBE = (raw: Val<'u32x4'>) =>
      mode === 'polyval' ? u32x4.shuffleLanes(raw, raw, [3, 2, 1, 0]) : u32x4.swapEndianness(raw);

    // Multiply z by x^8 mod (x^128 + x^7 + x^2 + x + 1) in BE-word u32x4 form (zero tables).
    const mulX8 = (z: Val<'u32x4'>) => {
      const a = u32.and(u32x4.extractLane(z, 3), u32.const(0xff));
      const r0 = u32.xor(u32.shl(a, 24), u32.shl(a, 23), u32.shl(a, 22), u32.shl(a, 17));
      if (f.flags.nativeSIMD) {
        const z8 = u8x16.fromN('u32x4', z);
        const s8 = u8x16.shuffleLanes(
          z8,
          zero8,
          [1, 2, 3, 16, 5, 6, 7, 0, 9, 10, 11, 4, 13, 14, 15, 8]
        );
        const shifted = u32x4.fromN('u8x16', s8);
        return u32x4.xor(shifted, u32x4.replaceLane(zero, 0, r0));
      }
      const z0 = u32x4.extractLane(z, 0);
      const z1 = u32x4.extractLane(z, 1);
      const z2 = u32x4.extractLane(z, 2);
      const z3 = u32x4.extractLane(z, 3);
      return mkVec32x4(
        u32x4,
        u32.xor(u32.shr(z0, 8), r0),
        u32.or(u32.shr(z1, 8), u32.shl(z0, 24)),
        u32.or(u32.shr(z2, 8), u32.shl(z1, 24)),
        u32.or(u32.shr(z3, 8), u32.shl(z2, 24))
      );
    };

    const m8Word = (w: Val<'u32'>, baseIdx: number, rev: boolean) => {
      const b0 = u32.and(w, u32.const(0xff));
      const b1 = u32.and(u32.shr(w, 8), u32.const(0xff));
      const b2 = u32.and(u32.shr(w, 16), u32.const(0xff));
      const b3 = u32.shr(w, 24);
      const bs = rev ? [b3, b2, b1, b0] : [b0, b1, b2, b3];
      const i0 = baseIdx === 0 ? bs[0]! : u32.add(bs[0]!, u32.const(baseIdx));
      const i1 = u32.add(bs[1]!, u32.const(baseIdx + 256));
      const i2 = u32.add(bs[2]!, u32.const(baseIdx + 512));
      const i3 = u32.add(bs[3]!, u32.const(baseIdx + 768));
      return u32x4.xor(
        u32x4.xor(table[i0].get(), table[i1].get()),
        u32x4.xor(table[i2].get(), table[i3].get())
      );
    };

    const activeMode = tableMode.get();
    f.ifElse(
      u32.eq(activeMode, u32.const(2)),
      [],
      () => {
        // Tier 2: 16-table M8 directly in raw byte order (16 v128 loads + 15 xors, zero reductions).
        const yRaw0 = ghashOutVec(f, y.get(), mode);
        if (m8Run) {
          y.set(toBE(m8Run(blocks, yRaw0)));
          return;
        }
        const isRev = mode === 'polyval';
        const [yRaw] = f.doN1([yRaw0], blocks, (chunkPos, sRaw) => {
          const x = u32x4.xor(sRaw, readMSG(f, buffer[chunkPos], clear));
          const w0 = u32x4.extractLane(x, isRev ? 3 : 0);
          const w1 = u32x4.extractLane(x, isRev ? 2 : 1);
          const w2 = u32x4.extractLane(x, isRev ? 1 : 2);
          const w3 = u32x4.extractLane(x, isRev ? 0 : 3);
          return [
            u32x4.xor(
              u32x4.xor(m8Word(w0, 0, isRev), m8Word(w1, 1024, isRev)),
              u32x4.xor(m8Word(w2, 2048, isRev), m8Word(w3, 3072, isRev))
            ),
          ];
        });
        y.set(toBE(yRaw));
      },
      () => {
        // Tier 1: 4-bit 2-table Shoup (512 B table, fast init & wipe for small inputs).
        const [yv] = f.doN1([y.get()], blocks, (chunkPos, s) => {
          const x = u32x4.xor(s, toBE(readMSG(f, buffer[chunkPos], clear)));
          let z = zero;
          for (let wi = 3; wi >= 0; wi--) {
            const w = u32x4.extractLane(x, wi);
            for (let k = 0; k < 4; k++) {
              if (wi < 3 || k > 0) z = mulX8(z);
              const b = k === 0 ? w : u32.shr(w, k * 8);
              const hi = u32.and(u32.shr(b, 4), u32.const(0xf));
              const lo = u32.add(u32.and(b, u32.const(0xf)), u32.const(16));
              z = u32x4.xor(z, u32x4.xor(table[hi].get(), table[lo].get()));
            }
          }
          return [z];
        });
        y.set(yv);
      }
    );
  });
};

// Constant-time GF(2^128) multiplication in bit-reflected GHASH BE-word order.
const gf128MulBE = (
  f: Pick<Scope, 'types' | 'doN'>,
  a: [Val<'u32'>, Val<'u32'>, Val<'u32'>, Val<'u32'>],
  b: [Val<'u32'>, Val<'u32'>, Val<'u32'>, Val<'u32'>]
): [Val<'u32'>, Val<'u32'>, Val<'u32'>, Val<'u32'>] => {
  const { u32 } = f.types;
  const z = u32.const(0);
  const res = f.doN(
    [z, z, z, z, b[0], b[1], b[2], b[3], a[0], a[1], a[2], a[3]],
    4,
    (_wi, z0, z1, z2, z3, v0, v1, v2, v3, a0, a1, a2, a3) => {
      const inner = f.doN(
        [z0, z1, z2, z3, v0, v1, v2, v3, a0],
        32,
        (_bit, z0, z1, z2, z3, v0, v1, v2, v3, aw) => {
          const m = u32.sub(u32.const(0), u32.shr(aw, 31));
          const nz0 = u32.xor(z0, u32.and(v0, m));
          const nz1 = u32.xor(z1, u32.and(v1, m));
          const nz2 = u32.xor(z2, u32.and(v2, m));
          const nz3 = u32.xor(z3, u32.and(v3, m));
          const [nv0, nv1, nv2, nv3] = ghashMul2(u32, v0, v1, v2, v3);
          return [nz0, nz1, nz2, nz3, nv0, nv1, nv2, nv3, u32.shl(aw, 1)];
        }
      );
      return [
        inner[0]!,
        inner[1]!,
        inner[2]!,
        inner[3]!,
        inner[4]!,
        inner[5]!,
        inner[6]!,
        inner[7]!,
        a1,
        a2,
        a3,
        z,
      ];
    }
  );
  return [res[0]!, res[1]!, res[2]!, res[3]!];
};

type GhashParSegs = {
  state: StructSpec<{ ghash: ReturnType<typeof ghashState> }>;
  ghashTable: ReturnType<typeof ghashTableSpec>;
  buffer: ArraySpec<ScalarSpec<'u32', unknown>, readonly [number, 4]>;
};

// Parallel GHASH / POLYVAL mixin for AEAD modules (aes_gcm, aes_gcmsiv).
// Splits >= 2*GHASH_PAR_CHUNK blocks across worker threads sharing the read-only 16-table M8,
// then folds chunk sums with H^4096 in GF(2^128) on the main thread.
export const ghashParallelOps =
  (mode: 'ghash' | 'polyval', bufBlocks: number) =>
  <M extends Segs & GhashParSegs, F extends FnRegistry>(mod: Module<M, F>) =>
    mod
      .fn(
        '_gf128Mul',
        ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
        ['u32', 'u32', 'u32', 'u32'],
        (f, a0, a1, a2, a3, b0, b1, b2, b3) => {
          if (!f.flags.threads) return [a0, a1, a2, a3];
          return gf128MulBE(f, [a0, a1, a2, a3], [b0, b1, b2, b3]);
        },
        { export: false }
      )
      .fn(
        '_ghashM8',
        ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
        ['u32', 'u32', 'u32', 'u32'],
        (f, startBlock, count, y0, y1, y2, y3) => {
          if (!f.flags.threads) return [y0, y1, y2, y3];
          const { u32, u32x4 } = f.types;
          const table = f.memory.ghashTable.data.reshape(GHASH_QM8_ENTRIES);
          const buffer = f.memory.buffer.as('u32x4').reshape(bufBlocks);
          const isRev = mode === 'polyval';
          const m8W = (w: Val<'u32'>, baseIdx: number) => {
            const b0 = u32.and(w, u32.const(0xff));
            const b1 = u32.and(u32.shr(w, 8), u32.const(0xff));
            const b2 = u32.and(u32.shr(w, 16), u32.const(0xff));
            const b3 = u32.shr(w, 24);
            const bs = isRev ? [b3, b2, b1, b0] : [b0, b1, b2, b3];
            const i0 = baseIdx === 0 ? bs[0]! : u32.add(bs[0]!, u32.const(baseIdx));
            const i1 = u32.add(bs[1]!, u32.const(baseIdx + 256));
            const i2 = u32.add(bs[2]!, u32.const(baseIdx + 512));
            const i3 = u32.add(bs[3]!, u32.const(baseIdx + 768));
            return u32x4.xor(
              u32x4.xor(table[i0].get(), table[i1].get()),
              u32x4.xor(table[i2].get(), table[i3].get())
            );
          };
          const [yRaw] = f.doN1([mkVec32x4(u32x4, y0, y1, y2, y3)], count, (i, sRaw) => {
            const x = u32x4.xor(sRaw, buffer[u32.add(startBlock, i)].get());
            const w0 = u32x4.extractLane(x, isRev ? 3 : 0);
            const w1 = u32x4.extractLane(x, isRev ? 2 : 1);
            const w2 = u32x4.extractLane(x, isRev ? 1 : 2);
            const w3 = u32x4.extractLane(x, isRev ? 0 : 3);
            return [
              u32x4.xor(
                u32x4.xor(m8W(w0, 0), m8W(w1, 1024)),
                u32x4.xor(m8W(w2, 2048), m8W(w3, 3072))
              ),
            ];
          });
          return [
            u32x4.extractLane(yRaw, 0),
            u32x4.extractLane(yRaw, 1),
            u32x4.extractLane(yRaw, 2),
            u32x4.extractLane(yRaw, 3),
          ];
        },
        { export: false }
      )
      .batchFn(
        '_ghashChunks',
        { lanes: 1, perThread: GHASH_PAR_CHUNK, export: false },
        ['u32'],
        (f, _lanes, chunkIdx, _perBatch, bufOff) => {
          if (!f.flags.threads) return;
          const { u32, u32x4 } = f.types;
          const z = u32.const(0);
          const [r0, r1, r2, r3] = (f.functions as any)._ghashM8.call(
            u32.add(bufOff, u32.shl(chunkIdx, 12)),
            u32.const(GHASH_PAR_CHUNK),
            z,
            z,
            z,
            z
          );
          f.memory.ghashTable.partials[chunkIdx].set(mkVec32x4(u32x4, r0, r1, r2, r3));
        }
      )
      .fn(
        '_ghashBlocks',
        ['u32', 'u32'],
        'void',
        (f, bufOff, blocks) => {
          const { u32, u32x4 } = f.types;
          const table = f.memory.ghashTable.data.reshape(GHASH_QM8_ENTRIES);
          const buffer = f.memory.buffer.as('u32x4').reshape(bufBlocks);
          const yMem = f.memory.state.ghash.y;
          const hMem = f.memory.state.ghash.h;
          const modeMem = f.memory.ghashTable.mode;
          if (!f.flags.threads) {
            ghashBlocks2Tier(f, blocks, buffer, yMem, hMem, table, modeMem, mode);
            return;
          }
          const callM8 = (start: Val<'u32'>, count: Val<'u32'>, y0: Val<'u32x4'>) => {
            const [r0, r1, r2, r3] = (f.functions as any)._ghashM8.call(
              start,
              count,
              u32x4.extractLane(y0, 0),
              u32x4.extractLane(y0, 1),
              u32x4.extractLane(y0, 2),
              u32x4.extractLane(y0, 3)
            );
            return mkVec32x4(u32x4, r0, r1, r2, r3);
          };
          const toBE = (raw: Val<'u32x4'>) =>
            mode === 'polyval'
              ? u32x4.shuffleLanes(raw, raw, [3, 2, 1, 0])
              : u32x4.swapEndianness(raw);
          const numChunks = u32.shr(blocks, 12);
          f.ifElse(
            u32.ge(numChunks, u32.const(2)),
            [],
            () => {
              f.ifElse(u32.lt(modeMem.get(), u32.const(2)), [], () => {
                ghashFillTables(f, hMem, table, mode, 16, 8, true);
                modeMem.set(u32.const(2));
              });
              (f.functions as any)._ghashChunks.call(
                u32.const(0),
                numChunks,
                u32.const(GHASH_PAR_CHUNK),
                bufOff
              );
              // Compute H^(4096) via 12 GF(2^128) squarings.
              const hInit = ghashLoadKeyBE(u32, hMem, mode);
              const [hp0, hp1, hp2, hp3] = f.doN(hInit, 12, (_i, c0, c1, c2, c3) =>
                (f.functions as any)._gf128Mul.call(c0, c1, c2, c3, c0, c1, c2, c3)
              );
              const y0v = yMem.get();
              const [fy0, fy1, fy2, fy3] = f.doN(
                [
                  u32x4.extractLane(y0v, 0),
                  u32x4.extractLane(y0v, 1),
                  u32x4.extractLane(y0v, 2),
                  u32x4.extractLane(y0v, 3),
                ],
                numChunks,
                (k, c0, c1, c2, c3) => {
                  const [m0, m1, m2, m3] = (f.functions as any)._gf128Mul.call(
                    c0,
                    c1,
                    c2,
                    c3,
                    hp0,
                    hp1,
                    hp2,
                    hp3
                  );
                  const pBE = toBE(readMSG(f, f.memory.ghashTable.partials[k], true));
                  return [
                    u32.xor(m0, u32x4.extractLane(pBE, 0)),
                    u32.xor(m1, u32x4.extractLane(pBE, 1)),
                    u32.xor(m2, u32x4.extractLane(pBE, 2)),
                    u32.xor(m3, u32x4.extractLane(pBE, 3)),
                  ];
                }
              );
              const yVec = mkVec32x4(u32x4, fy0, fy1, fy2, fy3);
              const parBlocks = u32.shl(numChunks, 12);
              const tail = u32.sub(blocks, parBlocks);
              f.ifElse(
                u32.ne(tail, u32.const(0)),
                [],
                () => {
                  yMem.set(
                    toBE(callM8(u32.add(bufOff, parBlocks), tail, ghashOutVec(f, yVec, mode)))
                  );
                },
                () => {
                  yMem.set(yVec);
                }
              );
            },
            () => {
              f.ifElse(
                u32.ne(bufOff, u32.const(0)),
                [],
                () => {
                  f.ifElse(u32.ne(blocks, u32.const(0)), [], () => {
                    f.ifElse(u32.lt(modeMem.get(), u32.const(2)), [], () => {
                      ghashFillTables(f, hMem, table, mode, 16, 8, true);
                      modeMem.set(u32.const(2));
                    });
                    yMem.set(toBE(callM8(bufOff, blocks, ghashOutVec(f, yMem.get(), mode))));
                  });
                },
                () => {
                  ghashBlocks2Tier(
                    f,
                    blocks,
                    buffer,
                    yMem,
                    hMem,
                    table,
                    modeMem,
                    mode,
                    false,
                    (b, y0) => callM8(u32.const(0), b, y0)
                  );
                }
              );
            }
          );
        },
        { export: false }
      );

const resetBatch = (
  f: Pick<Scope, 'types' | 'doN'> & {
    memory: {
      state: { range(pos: Val<'u32'>, len: Val<'u32'>): { as8(): { zero(): void } } };
      buffer: MemorySurface<BufSegs>['buffer'];
    };
  },
  pos: Val<'u32'>,
  len: Val<'u32'>,
  written: Val<'u32'>,
  blockLen: Val<'u32'>,
  max: Val<'u32'>
) => {
  const { u32 } = f.types;
  const perBlock = u32.div(blockLen, u32.const(4));
  // Reset clears key material and tables; hash init writes the caller key before each new run.
  f.memory.state.range(pos, len).as8().zero();
  const buffer = f.memory.buffer.reshape(pos, max, perBlock);
  f.doN(
    [],
    len,
    (cnt: Val<'u32'>) => (buffer[u32.add(pos, cnt)].as8().range(0, written).fill(0), [])
  );
};
const ghashBatchState = /* @__PURE__ */ struct({
  // Generic hash-state slot; GHASH/POLYVAL use ghash.y as the live accumulator.
  state: /* @__PURE__ */ array('u32', {}, 4),
  ghash: /* @__PURE__ */ ghashState(),
  table: /* @__PURE__ */ array('u32x4', {}, GHASH_QM8_ENTRIES),
});
const ghashMod = (name: string, mode: 'ghash' | 'polyval') =>
  new Module(name)
    .batchMem('state', ghashBatchState)
    .mem('buffer', array('u32', {}, CHUNKS, 4))
    .fn('_ghashOne', ['u32', 'u32', 'u32', 'u32'], 'void', (f, pos, b, max, pad) => {
      const { u32 } = f.types;
      const run = u32.sub(b, pad);
      const buffer = f.memory.buffer.reshape(pos, max, 4)[pos].as('u32x4').reshape(max);
      const st = f.memory.state[pos];
      const table = st.table.reshape(GHASH_QM8_ENTRIES);
      ghashBlocks2Tier(f, run, buffer, st.ghash.y, st.ghash.h, table, st.ghash.mode, mode, true);
    })
    .fn(
      'reset',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, pos, len, written, blockLen, max) => {
        const { u32 } = f.types;
        const perBlock = u32.div(blockLen, u32.const(4));
        const buffer = f.memory.buffer.reshape(pos, max, perBlock);
        f.doN([], len, (cnt: Val<'u32'>) => {
          const p = u32.add(pos, cnt);
          const st = f.memory.state[p];
          ghashResetTable(f, st.ghash.mode, st.table);
          st.state.as8().zero();
          st.ghash.as8().zero();
          buffer[p].as8().range(0, written).fill(0);
          return [];
        });
      }
    )
    .fn(
      'padding',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, batchPos, take, maxBlocks, left, blockLen) => {
        const { u32 } = f.types;
        const perBlock = u32.div(blockLen, u32.const(4));
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, perBlock)[batchPos].as8();
        // Raw GHASH/POLYVAL zero-pad the final partial block.
        f.ifElse(u32.ne(left, u32.const(0)), [], () =>
          f.doN([], left, (i) => (buffer[u32.add(take, i)].set(u32.const(0)), []))
        );
        // Empty input reports a dummy pad block so the block processor absorbs nothing.
        return u32.select(u32.eq(take, u32.const(0)), u32.const(1), u32.const(0));
      }
    )
    .fn('macInit', ['u32'], 'void', (f, batchPos) => ghashInitBatch(f, batchPos))
    .batchFn(
      'processBlocks',
      { lanes: 1, perThread: MIN_PER_THREAD },
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      (f, _l, p, b, m, _bl, _il, _lf, pad, _bufOff) => {
        f.functions._ghashOne.call(p, b, m, pad);
      }
    )
    .batchFn(
      'processOutBlocks',
      { lanes: 1, perThread: MIN_PER_THREAD },
      ['u32', 'u32', 'u32'],
      (f, l, p, b, m) => ghashOutBlocks(f, l, p, b, m, mode)
    );
const ghashOutBlocks = (
  f: Pick<Scope, 'types' | 'doN' | 'getTypeGeneric'> & {
    memory: {
      state: Pick<MemorySurface<GhashBatchSegs>['state'], symbol>;
      buffer: MemorySurface<BufSegs>['buffer'];
    };
  },
  lanes: number,
  pos: Val<'u32'>,
  b: Val<'u32'>,
  max: Val<'u32'>,
  mode: 'ghash' | 'polyval'
) => {
  const { u32 } = f.types;
  f.doN([], u32.const(lanes), (i: Val<'u32'>) => {
    const p = u32.add(pos, i);
    const buffer = f.memory.buffer.reshape(p, max, 4)[p].as('u32x4').reshape(max);
    const out = ghashOutVec(f, f.memory.state[p].ghash.y.get(), mode);
    // Fixed-output wrapper exposes at most one block; loop keeps the generic output interface.
    return (f.doN([], b, (chunkPos: Val<'u32'>) => (buffer[chunkPos].set(out), [])), []);
  });
};
const ghashInitBatch = (
  f: Pick<Scope, 'types' | 'ifElse'> & {
    memory: { state: Pick<MemorySurface<GhashBatchSegs>['state'], symbol> };
  },
  pos: Val<'u32'>
) => {
  const { u32, u32x4 } = f.types;
  const st = f.memory.state[pos];
  // Clear any previously active table entries if re-initialized without reset, then reset accumulator.
  ghashResetTable(f, st.ghash.mode, st.table);
  st.ghash.y.set(u32x4.const(0));
  st.state.set([u32.const(0), u32.const(0), u32.const(0), u32.const(0)]);
};
export const genGhash = (_type: TypeName, _opts: {}) => ghashMod('ghash', 'ghash');
export const genPolyval = (_type: TypeName, { reverse: _reverse }: { reverse: true }) =>
  ghashMod('polyval', 'polyval');
type U64View = ArrayLike<{ get: () => Val<'u64'>; set: (v: Val<'u64'>) => void }> & {
  as: (type: 'u32') => ArrayLike<{ get: () => Val<'u32'>; set: (v: Val<'u32'>) => void }>;
};
type U32Arr = ArrayLike<Val<'u32'>>;
// RFC 8439 §2.5: Poly1305 is modulo 2^130-5; split 130 bits into 5x26 or 10x13 limbs.
const WIDE_LIMB_COUNT = 5;
type LimbSpec = { bits: number; mask: number; count: number; hibit: number };
const makeSpec = (bits: number, count: number) => {
  const base = 1 << bits;
  // RFC 8439 §2.5: full 16-byte blocks append 2^128, stored as a top-limb bit offset.
  return { bits, mask: base - 1, count, hibit: 128 % bits };
};
const parseWithSpec = (u32: GetOps<'u32'>, W: Val<'u32'>[], hibit: Val<'u32'>, spec: LimbSpec) => {
  const mask = u32.const(spec.mask);
  const parts = new Array<Val<'u32', unknown>>(spec.count);
  // RFC 8439 §2.5.1 uses little-endian numbers; slice the 128-bit words into local limbs.
  for (let i = 0; i < spec.count; i++) {
    const bit = i * spec.bits;
    const lo = Math.floor(bit / 32);
    const shift = bit - lo * 32;
    let v = u32.shr(W[lo], shift);
    if (shift && lo + 1 < W.length) v = u32.or(v, u32.shl(W[lo + 1], 32 - shift));
    if (i === spec.count - 1) v = u32.or(v, hibit);
    parts[i] = u32.and(v, mask);
  }
  return parts;
};
const WIDE_LIMB_SPEC = /* @__PURE__ */ (() =>
  makeSpec((128 + 2) / WIDE_LIMB_COUNT, WIDE_LIMB_COUNT))();
const LIMB_SPEC = /* @__PURE__ */ (() =>
  makeSpec((128 + 2) / (WIDE_LIMB_COUNT * 2), WIDE_LIMB_COUNT * 2))();
const getSpec = (useWide: boolean) => (useWide ? WIDE_LIMB_SPEC : LIMB_SPEC);
type MulOps<T> = {
  add: (a: T, b: T) => T;
  mul: (a: T, b: T) => T;
  shr: (a: T, bits: number) => T;
  and: (a: T, b: T) => T;
  const: (n: number) => T;
  toU32: (a: T) => Val<'u32'>;
  fromU32: (a: Val<'u32'>) => T;
};
// RFC 8439 §2.5 multiply/reduce loop is shared across u32/u64 limb backends.
const makeMulOps = <T>(
  ops:
    | Pick<GetOps<'u32'>, 'add' | 'mul' | 'shr' | 'and' | 'const'>
    | Pick<GetOps<'u64'>, 'add' | 'mul' | 'shr' | 'and' | 'const'>,
  toU32: (a: T) => Val<'u32'>,
  fromU32: (a: Val<'u32'>) => T
): MulOps<T> => ({
  add: ops.add as unknown as MulOps<T>['add'],
  mul: ops.mul as unknown as MulOps<T>['mul'],
  shr: (a, bits) => ops.shr(a as never, bits) as T,
  and: ops.and as unknown as MulOps<T>['and'],
  const: ops.const as unknown as MulOps<T>['const'],
  toU32,
  fromU32,
});
const makeU64Ops = (u64: GetOps<'u64'>) =>
  makeMulOps<Val<'u64'>>(
    u64,
    (a) => u64.toN('u32', a),
    (a) => u64.fromN('u32', a)
  );
const mulReduce = <T>(
  ops: MulOps<T>,
  spec: LimbSpec,
  h: Val<'u32'>[],
  r: Val<'u32'>[],
  r5: Val<'u32'>[]
) => {
  const mask = ops.const(spec.mask);
  const d = new Array<T>(spec.count);
  let c = ops.const(0);
  for (let i = 0; i < spec.count; i++) {
    let sum0 = ops.const(0);
    let sum1 = ops.const(0);
    for (let j = 0; j < spec.count; j++) {
      const idx = i - j;
      // RFC 8439 §2.5: since p=2^130-5, high limbs fold back as r*5.
      const mul = idx >= 0 ? r[idx] : r5[idx + spec.count];
      const add = ops.mul(ops.fromU32(h[j]), ops.fromU32(mul));
      // Narrow u32 limbs split accumulation before carries so five products stay under 2^32.
      if (j < (spec.count === LIMB_SPEC.count ? WIDE_LIMB_COUNT : spec.count))
        sum0 = ops.add(sum0, add);
      else sum1 = ops.add(sum1, add);
    }
    let di = ops.add(c, sum0);
    c = ops.shr(di, spec.bits);
    di = ops.and(di, mask);
    di = ops.add(di, sum1);
    c = ops.add(c, ops.shr(di, spec.bits));
    d[i] = ops.and(di, mask);
  }
  d[0] = ops.add(d[0], ops.mul(c, ops.const(5)));
  c = ops.shr(d[0], spec.bits);
  d[0] = ops.and(d[0], mask);
  d[1] = ops.add(d[1], c);
  const out = new Array<Val<'u32'>>(spec.count);
  for (let i = 0; i < spec.count; i++) out[i] = ops.toU32(d[i]);
  return out;
};
const getU32Arr = (arr: U64View, len: number) => {
  const out = new Array<Val<'u32'>>(len);
  const view = arr.as('u32') as unknown as ArrayLike<{ get: () => Val<'u32'> }>;
  // Poly1305 limbs live in the low u32 half of each u64 slot; the high half is padding here.
  for (let i = 0; i < len; i++) out[i] = view[i * 2].get();
  return out;
};
const setU32Arr = (u32: GetOps<'u32'>, arr: U64View, vals: U32Arr, len: number, clearHi = true) => {
  const view = arr.as('u32') as unknown as ArrayLike<{ set: (v: Val<'u32'>) => void }>;
  for (let i = 0; i < len; i++) {
    const lo = i * 2;
    view[lo].set(vals[i]);
    // Key/pad writes clear padding.
    // Accumulator updates may skip because readers only load low halves.
    if (clearHi) view[lo + 1].set(u32.const(0));
  }
};
const polyFinish = (f: Pick<Scope, 'types'>, poly: PolyMem, spec: LimbSpec) => {
  const { u32, u64 } = f.types;
  const limbMask = u32.const(spec.mask);
  const c5 = u32.const(5);
  let H = getU32Arr(poly.h, spec.count);
  let c = u32.const(0);
  for (let i = 1; i < spec.count; i++) {
    const v = u32.add(H[i], c);
    c = u32.shr(v, spec.bits);
    H[i] = u32.and(v, limbMask);
  }
  H[0] = u32.add(H[0], u32.mul(c, c5));
  for (let i = 0; i < (spec.count === LIMB_SPEC.count ? 2 : 1); i++) {
    c = u32.shr(H[i], spec.bits);
    H[i] = u32.and(H[i], limbMask);
    H[i + 1] = u32.add(H[i + 1], c);
  }
  const G = new Array<Val<'u32'>>(spec.count);
  c = u32.const(0);
  for (let i = 0; i < spec.count; i++) {
    const v = u32.add(H[i], i === 0 ? c5 : c);
    c = u32.shr(v, spec.bits);
    // Keep the top limb unmasked so the final subtract can detect carry-out.
    // This fixes p-reduction edge cases.
    G[i] = i === spec.count - 1 ? v : u32.and(v, limbMask);
  }
  G[spec.count - 1] = u32.sub(G[spec.count - 1], u32.shl(u32.const(1), spec.bits));
  const m = u32.sub(u32.shr(G[spec.count - 1], 31), u32.const(1));
  const nm = u32.not(m);
  for (let i = 0; i < spec.count; i++) H[i] = u32.or(u32.and(H[i], nm), u32.and(G[i], m));
  const P = getU32Arr(poly.pad, 4);
  let carry = u64.const(0);
  // RFC 8439 §2.5: add s word-by-word and keep only the low 128-bit tag.
  for (let i = 0; i < 4; i++) {
    let h32 = u32.const(0);
    const wordStart = i * 32;
    for (let j = 0; j < H.length; j++) {
      const limbStart = j * spec.bits;
      if (limbStart + spec.bits <= wordStart || limbStart >= wordStart + 32) continue;
      const shift = limbStart - wordStart;
      const cur = shift === 0 ? H[j] : shift > 0 ? u32.shl(H[j], shift) : u32.shr(H[j], -shift);
      h32 = u32.or(h32, cur);
    }
    const w = u64.add(u64.add(u64.fromN('u32', h32), u64.fromN('u32', P[i])), carry);
    poly.tag[i].set(u64.toN('u32', w));
    carry = u64.shr(w, 32);
  }
};
const polyBlocksMul = <T>(
  f: Pick<Scope, 'types' | 'doN1' | 'ifElse'>,
  poly: PolyMem,
  b: Val<'u32'>,
  last: Val<'u32'>,
  l: Val<'u32'>,
  read: (chunkPos: Val<'u32'>) => Val<'u32'>[],
  spec: LimbSpec,
  r: Val<'u32'>[],
  r5: Val<'u32'>[],
  ops: MulOps<T>,
  set: (H: Val<'u32'>[]) => void
) => {
  const { u32 } = f.types;
  f.ifElse(u32.ne(b, u32.const(0)), [], () => {
    let H = getU32Arr(poly.h, spec.count);
    [H] = f.doN1([H], b, (chunkPos: Val<'u32'>, H: Val<'u32', unknown>[]) => {
      // RFC 8439 §2.5: short final blocks already carry the byte-aligned 0x01 from padding.
      const hibit = u32.select(
        u32.and(last, u32.and(u32.eq(u32.add(chunkPos, u32.const(1)), b), u32.ne(l, u32.const(0)))),
        u32.const(0),
        u32.shl(u32.const(1), spec.hibit)
      );
      const m = parseWithSpec(u32, read(chunkPos), hibit, spec);
      const a = new Array<Val<'u32'>>(spec.count);
      for (let i = 0; i < spec.count; i++) a[i] = u32.add(H[i], m[i]);
      return [mulReduce(ops, spec, a, r, r5)];
    });
    set(H);
  });
};
// Parallel 2-pass carry reduction for 5-limb 26-bit u64 accumulators (p = 2^130 - 5).
// Ends with H[0] < 2^26 and H[1..4] < 2^26 + 2048 so polyFinish's invariants hold.
const polyReduce5 = (u64: GetOps<'u64'>, s: Val<'u64'>[]): Val<'u32'>[] => {
  const mask = u64.const(WIDE_LIMB_SPEC.mask);
  const c5 = u64.const(5);
  // Pass 1: all 5 carries independent (breaks 5-stage serial dependency chain).
  const c0 = u64.shr(s[0], 26);
  const c1 = u64.shr(s[1], 26);
  const c2 = u64.shr(s[2], 26);
  const c3 = u64.shr(s[3], 26);
  const c4 = u64.shr(s[4], 26);
  const t0 = u64.add(u64.and(s[0], mask), u64.mul(c4, c5));
  const t1 = u64.add(u64.and(s[1], mask), c0);
  const t2 = u64.add(u64.and(s[2], mask), c1);
  const t3 = u64.add(u64.and(s[3], mask), c2);
  const t4 = u64.add(u64.and(s[4], mask), c3);
  // Pass 2: fold remaining carries in parallel.
  const d0 = u64.shr(t0, 26);
  const d1 = u64.shr(t1, 26);
  const d2 = u64.shr(t2, 26);
  const d3 = u64.shr(t3, 26);
  const d4 = u64.shr(t4, 26);
  let o0 = u64.add(u64.and(t0, mask), u64.mul(d4, c5));
  let o1 = u64.add(u64.and(t1, mask), d0);
  const o2 = u64.add(u64.and(t2, mask), d1);
  const o3 = u64.add(u64.and(t3, mask), d2);
  const o4 = u64.add(u64.and(t4, mask), d3);
  // Guarantee o0 < 2^26 for polyFinish.
  const f0 = u64.shr(o0, 26);
  o0 = u64.and(o0, mask);
  o1 = u64.add(o1, f0);
  return [
    u64.toN('u32', o0),
    u64.toN('u32', o1),
    u64.toN('u32', o2),
    u64.toN('u32', o3),
    u64.toN('u32', o4),
  ];
};
const polyBlocksMul4 = (
  f: Pick<Scope, 'types' | 'doN1' | 'ifElse'>,
  poly: PolyMem,
  b: Val<'u32'>,
  last: Val<'u32'>,
  l: Val<'u32'>,
  read: (chunkPos: Val<'u32'>) => Val<'u32'>[]
) => {
  const { u32, u64 } = f.types;
  const spec = WIDE_LIMB_SPEC;
  const u64ops = makeU64Ops(u64);
  const setH = (H: Val<'u32'>[]) => {
    for (let i = 0; i < spec.count; i++) poly.h[i].set(u64.fromN('u32', H[i]));
  };
  const runSmall = (chunk: Val<'u32'>, rd: (chunkPos: Val<'u32'>) => Val<'u32'>[]) => {
    f.ifElse(u32.ne(chunk, u32.const(0)), [], () => {
      const rU = new Array<Val<'u64'>>(spec.count);
      const r5U = new Array<Val<'u64'>>(spec.count);
      for (let i = 0; i < spec.count; i++) {
        rU[i] = poly.r[3][i].get();
        r5U[i] = poly.r5[3][i].get();
      }
      let H = getU32Arr(poly.h, spec.count);
      [H] = f.doN1([H], chunk, (chunkPos: Val<'u32'>, H: Val<'u32', unknown>[]) => {
        const hibit = u32.select(
          u32.and(
            last,
            u32.and(u32.eq(u32.add(chunkPos, u32.const(1)), chunk), u32.ne(l, u32.const(0)))
          ),
          u32.const(0),
          u32.shl(u32.const(1), spec.hibit)
        );
        const m = parseWithSpec(u32, rd(chunkPos), hibit, spec);
        const a = new Array<Val<'u64'>>(spec.count);
        for (let i = 0; i < spec.count; i++) a[i] = u64.fromN('u32', u32.add(H[i], m[i]));
        const s = new Array<Val<'u64'>>(spec.count);
        for (let j = 0; j < spec.count; j++) {
          let acc = u64.mul(a[0], j >= 0 ? rU[j] : r5U[j + spec.count]);
          for (let k = 1; k < spec.count; k++) {
            const idx = j - k;
            acc = u64.add(acc, u64.mul(a[k], idx >= 0 ? rU[idx] : r5U[idx + spec.count]));
          }
          s[j] = acc;
        }
        return [polyReduce5(u64, s)];
      });
      setH(H);
    });
  };
  const hasPartial = u32.and(last, u32.ne(l, u32.const(0)));
  const fullBlocks = u32.sub(b, u32.select(hasPartial, u32.const(1), u32.const(0)));
  const groups = u32.shr(fullBlocks, 2);
  f.ifElse(
    u32.ne(groups, u32.const(0)),
    [],
    () => {
      // Lazy power table: compute r^2, r^3, r^4 only when >= 4 full blocks are processed.
      f.ifElse(u32.eq(poly.hasPow.get(), u32.const(0)), [], () => {
        const r1 = getU32Arr(poly.r[3], spec.count);
        const r5_1 = getU32Arr(poly.r5[3], spec.count);
        const c5 = u32.const(5);
        let prev = r1;
        for (let j = 1; j < 4; j++) {
          const cur = mulReduce(u64ops, spec, prev, r1, r5_1);
          for (let i = 0; i < spec.count; i++) {
            poly.r[3 - j][i].set(u64.fromN('u32', cur[i]));
            poly.r5[3 - j][i].set(u64.fromN('u32', u32.mul(cur[i], c5)));
          }
          prev = cur;
        }
        poly.hasPow.set(u32.const(1));
      });
      // Hoist r^4..r and 5*r^4..5*r directly as u64 locals before the loop.
      const rU = new Array<Val<'u64'>[]>(4);
      const r5U = new Array<Val<'u64'>[]>(4);
      for (let i = 0; i < 4; i++) {
        rU[i] = new Array<Val<'u64'>>(spec.count);
        r5U[i] = new Array<Val<'u64'>>(spec.count);
        for (let j = 0; j < spec.count; j++) {
          rU[i][j] = poly.r[i][j].get();
          r5U[i][j] = poly.r5[i][j].get();
        }
      }
      let H = getU32Arr(poly.h, spec.count);
      const hibit = u32.shl(u32.const(1), spec.hibit);
      [H] = f.doN1([H], groups, (gi: Val<'u32'>, H: Val<'u32', unknown>[]) => {
        const base = u32.shl(gi, 2);
        const m0 = parseWithSpec(u32, read(base), hibit, spec);
        const m1 = parseWithSpec(u32, read(u32.add(base, u32.const(1))), hibit, spec);
        const m2 = parseWithSpec(u32, read(u32.add(base, u32.const(2))), hibit, spec);
        const m3 = parseWithSpec(u32, read(u32.add(base, u32.const(3))), hibit, spec);
        const a0 = new Array<Val<'u64'>>(spec.count);
        const a1 = new Array<Val<'u64'>>(spec.count);
        const a2 = new Array<Val<'u64'>>(spec.count);
        const a3 = new Array<Val<'u64'>>(spec.count);
        for (let i = 0; i < spec.count; i++) {
          a0[i] = u64.fromN('u32', u32.add(H[i], m0[i]));
          a1[i] = u64.fromN('u32', m1[i]);
          a2[i] = u64.fromN('u32', m2[i]);
          a3[i] = u64.fromN('u32', m3[i]);
        }
        const inputs = [a0, a1, a2, a3];
        const d = new Array<Val<'u64'>[]>(4);
        // Four full-block updates fold to (H+m0)r^4 + m1r^3 + m2r^2 + m3r.
        for (let i = 0; i < 4; i++) {
          const hU = inputs[i];
          const ri = rU[i];
          const r5i = r5U[i];
          const di = new Array<Val<'u64'>>(spec.count);
          for (let j = 0; j < spec.count; j++) {
            let acc = u64.mul(hU[0], ri[j]);
            for (let k = 1; k < spec.count; k++) {
              const idx = j - k;
              acc = u64.add(acc, u64.mul(hU[k], idx >= 0 ? ri[idx] : r5i[idx + spec.count]));
            }
            di[j] = acc;
          }
          d[i] = di;
        }
        const s = new Array<Val<'u64'>>(spec.count);
        for (let i = 0; i < spec.count; i++)
          s[i] = u64.add(u64.add(d[0][i], d[1][i]), u64.add(d[2][i], d[3][i]));
        return [polyReduce5(u64, s)];
      });
      setH(H);
      const done = u32.shl(groups, 2);
      const tail = u32.sub(b, done);
      f.ifElse(u32.ne(tail, u32.const(0)), [], () => {
        runSmall(tail, (chunkPos: Val<'u32'>) => read(u32.add(done, chunkPos)));
      });
    },
    () => {
      runSmall(b, read);
    }
  );
};
const polyBlocksDual = (
  f: Pick<Scope, 'flags' | 'types' | 'doN1' | 'ifElse'>,
  poly: PolyMem,
  b: Val<'u32'>,
  last: Val<'u32'>,
  l: Val<'u32'>,
  read: (chunkPos: Val<'u32'>) => Val<'u32'>[]
) => {
  if (f.flags.native64bit) {
    polyBlocksMul4(f, poly, b, last, l, read);
    return;
  }
  const { u32 } = f.types;
  polyBlocksMul<Val<'u32'>>(
    f,
    poly,
    b,
    last,
    l,
    read,
    LIMB_SPEC,
    getU32Arr(poly.r[3], LIMB_SPEC.count),
    getU32Arr(poly.r5[3], LIMB_SPEC.count),
    makeMulOps<Val<'u32'>>(
      u32,
      (a) => a,
      (a) => a
    ),
    (H) => setU32Arr(u32, poly.h, H, LIMB_SPEC.count, false)
  );
};
export const polyInitWords = (
  f: Pick<Scope, 'flags' | 'types'>,
  poly: PolyMem,
  kWords: Val<'u32'>[]
) => {
  const { u32, u64 } = f.types;
  const spec = getSpec(!!f.flags.native64bit);
  // RFC 8439 §2.5.1: clamp r &= 0x0ffffffc0ffffffc0ffffffc0fffffff (in LE u32 words).
  const w = [
    u32.and(kWords[0], u32.const(0x0fffffff)),
    u32.and(kWords[1], u32.const(0x0ffffffc)),
    u32.and(kWords[2], u32.const(0x0ffffffc)),
    u32.and(kWords[3], u32.const(0x0ffffffc)),
  ];
  const rArr = parseWithSpec(u32, w, u32.const(0), spec);
  const c5 = u32.const(5);
  const r5Arr = rArr.map((v) => u32.mul(v, c5));
  if (f.flags.native64bit) {
    for (let i = 0; i < WIDE_LIMB_COUNT; i++) {
      poly.r[3][i].set(u64.fromN('u32', rArr[i]));
      poly.r5[3][i].set(u64.fromN('u32', r5Arr[i]));
    }
    for (let i = 0; i < 4; i++) poly.pad[i].set(u64.fromN('u32', kWords[4 + i]));
    poly.hasPow.set(u32.const(0));
  } else {
    setU32Arr(u32, poly.r[3], rArr, LIMB_SPEC.count);
    setU32Arr(u32, poly.r5[3], r5Arr, LIMB_SPEC.count);
    setU32Arr(u32, poly.pad, [kWords[4], kWords[5], kWords[6], kWords[7]], 4);
  }
  poly.h.as8().zero();
};
const polyInit = (f: Pick<Scope, 'flags' | 'types'>, poly: PolyMem) => {
  const k32 = poly.key.as32();
  const words = new Array<Val<'u32'>>(8);
  for (let i = 0; i < 8; i++) words[i] = k32[i].get();
  polyInitWords(f, poly, words);
};
const polyPadAt = (
  f: Pick<Scope, 'types' | 'ifElse'> & {
    memory: { buffer: Pick<MemorySurface<BufSegs>['buffer'], 'as8'> };
  },
  base: Val<'u32'>,
  take: Val<'u32'>,
  left: Val<'u32'>
) => {
  const { u32 } = f.types;
  const buffer = f.memory.buffer.as8();
  // RFC 8439 §2.5: short final Poly1305 blocks append 0x01, then zero-fill to 16 bytes.
  f.ifElse(u32.ne(left, u32.const(0)), [], () => {
    const off = u32.add(base, take);
    buffer[off].set(u32.const(1));
    // Keep the fixed loop value-preserving after the RFC 8439 zero-fill span.
    for (let i = 1; i < 16; i++) {
      const idx = u32.add(off, u32.const(i));
      buffer[idx].set(u32.select(u32.lt(u32.const(i), left), u32.const(0), buffer[idx].get()));
    }
  });
};
const POLY_PAR_CHUNK = 4096;
const POLY_PAR_MAX_CHUNKS = 256;

const polyRunMul4Groups = (
  f: Pick<Scope, 'types' | 'doN1'>,
  poly: PolyMem,
  initH: Val<'u32'>[],
  groups: Val<'u32'>,
  read: (blockPos: Val<'u32'>) => Val<'u32'>[]
): Val<'u32'>[] => {
  const { u32, u64 } = f.types;
  const spec = WIDE_LIMB_SPEC;
  const rU = new Array<Val<'u64'>[]>(4);
  const r5U = new Array<Val<'u64'>[]>(4);
  for (let i = 0; i < 4; i++) {
    rU[i] = new Array<Val<'u64'>>(spec.count);
    r5U[i] = new Array<Val<'u64'>>(spec.count);
    for (let j = 0; j < spec.count; j++) {
      rU[i][j] = poly.r[i][j].get();
      r5U[i][j] = poly.r5[i][j].get();
    }
  }
  const hibit = u32.shl(u32.const(1), spec.hibit);
  const [H] = f.doN1([initH], groups, (gi: Val<'u32'>, H: Val<'u32', unknown>[]) => {
    const base = u32.shl(gi, 2);
    const m0 = parseWithSpec(u32, read(base), hibit, spec);
    const m1 = parseWithSpec(u32, read(u32.add(base, u32.const(1))), hibit, spec);
    const m2 = parseWithSpec(u32, read(u32.add(base, u32.const(2))), hibit, spec);
    const m3 = parseWithSpec(u32, read(u32.add(base, u32.const(3))), hibit, spec);
    const a0 = new Array<Val<'u64'>>(spec.count);
    const a1 = new Array<Val<'u64'>>(spec.count);
    const a2 = new Array<Val<'u64'>>(spec.count);
    const a3 = new Array<Val<'u64'>>(spec.count);
    for (let i = 0; i < spec.count; i++) {
      a0[i] = u64.fromN('u32', u32.add(H[i], m0[i]));
      a1[i] = u64.fromN('u32', m1[i]);
      a2[i] = u64.fromN('u32', m2[i]);
      a3[i] = u64.fromN('u32', m3[i]);
    }
    const inputs = [a0, a1, a2, a3];
    const d = new Array<Val<'u64'>[]>(4);
    for (let i = 0; i < 4; i++) {
      const hU = inputs[i];
      const ri = rU[i];
      const r5i = r5U[i];
      const di = new Array<Val<'u64'>>(spec.count);
      for (let j = 0; j < spec.count; j++) {
        let acc = u64.mul(hU[0], ri[j]);
        for (let k = 1; k < spec.count; k++) {
          const idx = j - k;
          acc = u64.add(acc, u64.mul(hU[k], idx >= 0 ? ri[idx] : r5i[idx + spec.count]));
        }
        di[j] = acc;
      }
      d[i] = di;
    }
    const s = new Array<Val<'u64'>>(spec.count);
    for (let i = 0; i < spec.count; i++)
      s[i] = u64.add(u64.add(d[0][i], d[1][i]), u64.add(d[2][i], d[3][i]));
    return [polyReduce5(u64, s)];
  });
  return H;
};

export const poly1305Ops =
  // AEAD callers pass false because ciphertext must remain in buffer after MAC reads it.
  (clearBuffer = true, bufBlocks = CHUNKS) =>
    <M extends Segs & PolySegs, F extends FnRegistry>(mod: Module<M, F>) =>
      mod
        .mem('polyPartials', array('u32', {}, POLY_PAR_MAX_CHUNKS, WIDE_LIMB_COUNT))
        .fn('macInit', [], 'void', (f) => polyInit(f, f.memory.state.poly))
        .fn('macPadAt', ['u32', 'u32', 'u32'], 'void', polyPadAt)
        .fn(
          '_polyMul',
          ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
          ['u32', 'u32', 'u32', 'u32', 'u32'],
          (f, a0, a1, a2, a3, a4, b0, b1, b2, b3, b4) => {
            if (!f.flags.threads || !f.flags.native64bit) return [a0, a1, a2, a3, a4];
            const { u32, u64 } = f.types;
            const c5 = u32.const(5);
            const b = [b0, b1, b2, b3, b4];
            const b5 = b.map((v) => u32.mul(v, c5));
            return mulReduce(makeU64Ops(u64), WIDE_LIMB_SPEC, [a0, a1, a2, a3, a4], b, b5);
          },
          { export: false }
        )
        .fn(
          '_polyMul4',
          ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
          ['u32', 'u32', 'u32', 'u32', 'u32'],
          (f, startBlock, groups, h0, h1, h2, h3, h4) => {
            if (!f.flags.threads || !f.flags.native64bit) return [h0, h1, h2, h3, h4];
            const { u32 } = f.types;
            const buffer = f.memory.buffer.reshape(bufBlocks, 4);
            return polyRunMul4Groups(f, f.memory.state.poly, [h0, h1, h2, h3, h4], groups, (pos) =>
              readMSG(f, buffer[u32.add(startBlock, pos)], clearBuffer)
            );
          },
          { export: false }
        )
        .batchFn(
          '_polyChunks',
          { lanes: 1, perThread: POLY_PAR_CHUNK, export: false },
          ['u32'],
          (f, _lanes, chunkIdx, _perBatch, baseBlocks) => {
            if (!f.flags.threads || !f.flags.native64bit) return;
            const { u32 } = f.types;
            const z = u32.const(0);
            const start = u32.add(baseBlocks, u32.shl(chunkIdx, 12));
            const H = (f.functions as any)._polyMul4.call(
              start,
              u32.const(POLY_PAR_CHUNK >>> 2),
              z,
              z,
              z,
              z,
              z
            );
            (f.memory.polyPartials[chunkIdx] as any).set(H);
          }
        )
        .fn(
          'macBlocksAt',
          ['u32', 'u32', 'u32', 'u32'],
          'void',
          (f, base, blocks, isLast, left) => {
            const { u32, u64 } = f.types;
            const buffer = f.memory.buffer.reshape(bufBlocks, 4);
            const baseBlocks = u32.shr(base, 4);
            const readBlock = (chunkPos: Val<'u32'>) =>
              readMSG(f, buffer[u32.add(baseBlocks, chunkPos)], clearBuffer);
            if (!f.flags.threads || !f.flags.native64bit) {
              polyBlocksDual(f, f.memory.state.poly, blocks, isLast, left, readBlock);
              return;
            }
            const poly = f.memory.state.poly;
            const spec = WIDE_LIMB_SPEC;
            const c5 = u32.const(5);
            const fns = f.functions as any;
            const setH = (H: Val<'u32'>[]) => {
              for (let i = 0; i < spec.count; i++) poly.h[i].set(u64.fromN('u32', H[i]!));
            };
            const ensurePow = () => {
              f.ifElse(u32.eq(poly.hasPow.get(), u32.const(0)), [], () => {
                const r1 = getU32Arr(poly.r[3], spec.count);
                f.doN([r1], 3, (j, prev: Val<'u32'>[]) => {
                  const cur = fns._polyMul.call(...prev, ...r1) as Val<'u32'>[];
                  const slot = u32.sub(u32.const(2), j);
                  for (let i = 0; i < spec.count; i++) {
                    poly.r[slot][i].set(u64.fromN('u32', cur[i]!));
                    poly.r5[slot][i].set(u64.fromN('u32', u32.mul(cur[i]!, c5)));
                  }
                  return [cur];
                });
                poly.hasPow.set(u32.const(1));
              });
            };
            const hasPartial = u32.and(isLast, u32.ne(left, u32.const(0)));
            const fullBlocks = u32.sub(blocks, u32.select(hasPartial, u32.const(1), u32.const(0)));
            f.ifElse(u32.ge(fullBlocks, u32.const(4)), [], () => ensurePow());
            const numChunks = u32.shr(fullBlocks, 12);
            const [startOff, remBlocks] = f.ifElse(
              u32.ge(numChunks, u32.const(2)),
              [baseBlocks, blocks],
              (_s, _r) => {
                fns._polyChunks.call(
                  u32.const(0),
                  numChunks,
                  u32.const(POLY_PAR_CHUNK),
                  baseBlocks
                );
                // Compute r^(4096) mod (2^130 - 5) via 12 squarings.
                const r1 = getU32Arr(poly.r[3], spec.count);
                const [rC] = f.doN([r1], 12, (_i, cur: Val<'u32'>[]) => [
                  fns._polyMul.call(...cur, ...cur) as Val<'u32'>[],
                ]);
                const H0 = getU32Arr(poly.h, spec.count);
                const [H] = f.doN([H0], numChunks, (k, curH: Val<'u32'>[]) => {
                  const prod = fns._polyMul.call(...curH, ...rC) as Val<'u32'>[];
                  const P = readMSG(f, f.memory.polyPartials[k], true);
                  const sum = prod.map((v, i) => u64.fromN('u32', u32.add(v, P[i]!)));
                  return [polyReduce5(u64, sum)];
                });
                setH(H);
                const parBlocks = u32.shl(numChunks, 12);
                return [u32.add(baseBlocks, parBlocks), u32.sub(blocks, parBlocks)];
              }
            );
            // Process remaining blocks (either < 8192-block input or < 4096-block parallel tail).
            f.ifElse(u32.ne(remBlocks, u32.const(0)), [], () => {
              const remFull = u32.sub(
                remBlocks,
                u32.select(hasPartial, u32.const(1), u32.const(0))
              );
              const remGroups = u32.shr(remFull, 2);
              f.ifElse(u32.ne(remGroups, u32.const(0)), [], () => {
                const H0 = getU32Arr(poly.h, spec.count);
                const H = fns._polyMul4.call(startOff, remGroups, ...H0) as Val<'u32'>[];
                setH(H);
              });
              const done = u32.shl(remGroups, 2);
              const tail = u32.sub(remBlocks, done);
              const tailOff = u32.add(startOff, done);
              f.ifElse(u32.ne(tail, u32.const(0)), [], () => {
                const rU = new Array<Val<'u64'>>(spec.count);
                const r5U = new Array<Val<'u64'>>(spec.count);
                for (let i = 0; i < spec.count; i++) {
                  rU[i] = poly.r[3][i].get();
                  r5U[i] = poly.r5[3][i].get();
                }
                const H0 = getU32Arr(poly.h, spec.count);
                const [H] = f.doN1(
                  [H0],
                  tail,
                  (chunkPos: Val<'u32'>, curH: Val<'u32', unknown>[]) => {
                    const hibit = u32.select(
                      u32.and(
                        isLast,
                        u32.and(
                          u32.eq(u32.add(chunkPos, u32.const(1)), tail),
                          u32.ne(left, u32.const(0))
                        )
                      ),
                      u32.const(0),
                      u32.shl(u32.const(1), spec.hibit)
                    );
                    const m = parseWithSpec(
                      u32,
                      readMSG(f, buffer[u32.add(tailOff, chunkPos)], clearBuffer),
                      hibit,
                      spec
                    );
                    const a = new Array<Val<'u64'>>(spec.count);
                    for (let i = 0; i < spec.count; i++)
                      a[i] = u64.fromN('u32', u32.add(curH[i], m[i]));
                    const s = new Array<Val<'u64'>>(spec.count);
                    for (let j = 0; j < spec.count; j++) {
                      let acc = u64.mul(a[0], j >= 0 ? rU[j] : r5U[j + spec.count]);
                      for (let k = 1; k < spec.count; k++) {
                        const idx = j - k;
                        acc = u64.add(
                          acc,
                          u64.mul(a[k], idx >= 0 ? rU[idx] : r5U[idx + spec.count])
                        );
                      }
                      s[j] = acc;
                    }
                    return [polyReduce5(u64, s)];
                  }
                );
                setH(H);
              });
            });
          }
        )
        .fn(
          // Called without args by AEAD modules.
          // Keep the signature empty to avoid awasm arg mismatch.
          'macFinish',
          [],
          'void',
          (f) => polyFinish(f, f.memory.state.poly, getSpec(!!f.flags.native64bit))
        );
// RFC 8439 §2.5 Poly1305 state: key, r powers, accumulator, s pad, and tag.
export const polyStateSpec = () =>
  struct({
    key: array('u64', {}, 4),
    r: array('u64', {}, 4, 10),
    r5: array('u64', {}, 4, 10),
    h: array('u64', {}, 10),
    pad: array('u64', {}, 8),
    tag: array('u32', {}, 4),
    hasPow: 'u32',
  });
const polyState = /* @__PURE__ */ polyStateSpec();
const polyBatchState = /* @__PURE__ */ struct({
  // Generic batch scratch/reset slot; Poly1305 arithmetic state lives in the poly field.
  state: /* @__PURE__ */ array('u32', {}, 10),
  poly: polyState,
});
// Raw Poly1305 module; AEAD callers build RFC 8439 §2.8.1 zero-padded MAC input separately.
export const genPoly1305 = (type: TypeName, _opts: {}) =>
  new Module('poly1305')
    .batchMem('state', polyBatchState)
    .mem('buffer', array('u32', {}, CHUNKS, 4))
    .fn('macInit', ['u32'], 'void', (f, batchPos) => polyInit(f, f.memory.state[batchPos].poly))
    .fn('macPadAt', ['u32', 'u32', 'u32'], 'void', polyPadAt)
    .fn(
      'macBlocksAt',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batch, base, blocks, isLast, left) => {
        const { u32 } = f.types;
        const buffer = f.memory.buffer.reshape(CHUNKS, 4);
        const readBlock = (chunkPos: Val<'u32'>) =>
          readMSG(f, buffer[u32.add(u32.shr(base, 4), chunkPos)], true);
        polyBlocksDual(f, f.memory.state[batch].poly, blocks, isLast, left, readBlock);
      }
    )
    .fn('macFinish', ['u32'], 'void', (f, batchPos) => {
      // Batch mode: finish only the active batch slot to avoid re-finalizing others.
      polyFinish(f, f.memory.state[batchPos].poly, getSpec(!!f.flags.native64bit));
    })
    .fn(
      'padding',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, batchPos, take, maxBlocks, left, blockLen) => {
        const { u32 } = f.types;
        const base = u32.mul(batchPos, u32.mul(maxBlocks, blockLen));
        f.functions.macPadAt.call(base, take, left);
        return u32.select(u32.eq(take, u32.const(0)), u32.const(1), u32.const(0));
      }
    )
    .batchFn(
      'processBlocks',
      { lanes: getLanes(type), perThread: MIN_PER_THREAD },
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      (f, l, p, b, max, len, last, left, pad, _bufOff) => {
        const { u32 } = f.types;
        const run = u32.sub(b, pad);
        f.doN([], u32.const(l), (i) => {
          const pos = u32.add(p, i);
          const base = u32.mul(pos, u32.mul(max, len));
          return (f.functions.macBlocksAt.call(pos, base, run, last, left), []);
        });
      }
    )
    .fn('reset', ['u32', 'u32', 'u32', 'u32', 'u32'], 'void', resetBatch)
    .batchFn(
      'processOutBlocks',
      { lanes: getLanes(type), perThread: MIN_PER_THREAD },
      ['u32', 'u32', 'u32'],
      (f, l, p, b, max) => {
        const { u32 } = f.types;
        f.doN([], u32.const(l), (i) => {
          const pos = u32.add(p, i);
          const buffer = f.memory.buffer.reshape(pos, max, 4)[pos];
          f.functions.macFinish.call(pos);
          const tag = f.memory.state[pos].poly.tag;
          const tagOut = [tag[0].get(), tag[1].get(), tag[2].get(), tag[3].get()];
          f.doN([], b, (chunkPos) => (buffer[chunkPos].set(tagOut), []));
          return [];
        });
      }
    );
type BufSegs = { buffer: ArraySpec<ScalarSpec<'u32', unknown>, readonly [number, 4]> };
type StateSeg<S> = { state: S } & BufSegs;
type GhashBatchSegs = StateSeg<ArraySpec<typeof ghashBatchState, readonly [number]>>;
type PolySegs = StateSeg<StructSpec<{ poly: typeof polyState }>>;
type PolyMem = MemorySurface<{ poly: typeof polyState }>['poly'];
