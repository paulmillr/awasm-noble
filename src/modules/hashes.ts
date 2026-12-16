/**
 * Core hash functions logic.
 * Contains SHA1, SHA2, SHA3, BLAKE2, BLAKE3, RIPEMD, MD5.
 * The file is not used in end-user code. Instead, it's used by awasm-compiler
 * to generate different build targets (wasm, wasm_threads, runtime).
 * @module
 */
import type {
  ArraySpec,
  FnRegistry,
  GetOps,
  ScalarSpec,
  Scope,
  Segs,
  StructSpec,
  Val,
} from '@awasm/compiler/module.js';
import { array, Module, struct, toGeneric, type Shift } from '@awasm/compiler/module.js';
import {
  type MaskType,
  type OpsFnForType,
  type TypeName,
  type UnsignedType,
} from '@awasm/compiler/types.js';
import * as constants from '../constants.ts';
import { CHUNKS, getLanes, MIN_PER_THREAD, readMSG } from './utils.ts';

const _0n = /* @__PURE__ */ BigInt(0);
const _8n = /* @__PURE__ */ BigInt(8);
// Lower per-thread threshold for hash processBlocks: gated adaptive spin keeps <=W/2 dispatch ~1us.
const HASH_PER_THREAD = 128;

// Generic Chi and Maj functions: use 1-op v128.bitselect (ARM64 NEON bsl) on SIMD
// and 3-op Chi / 4-op Maj on scalar WASM.
function Chi<V extends Val<UnsignedType, G>, G = unknown>(
  T: GetOps<UnsignedType, G>,
  a: V,
  b: V,
  c: V
): V {
  if (T.name.includes('x')) return (T as any).select(a, b, c) as V;
  return T.xor(c, T.and(a, T.xor(b, c))) as V;
}
function Maj<V extends Val<UnsignedType, G>, G = unknown>(
  T: GetOps<UnsignedType, G>,
  a: V,
  b: V,
  c: V
): V {
  if (T.name.includes('x')) return (T as any).select(T.xor(a, b), c, a) as V;
  return T.or(T.and(a, b), T.and(c, T.or(a, b))) as V;
}

type PadCounterReq<T extends TypeName> = {
  state: ArraySpec<
    StructSpec<{
      counter: ScalarSpec<'u64'>;
      state: ArraySpec<ScalarSpec<UnsignedType, T>, readonly [number]>;
    }>,
    readonly [number]
  >;
  buffer: ArraySpec<ScalarSpec<UnsignedType, T>>;
};

function padCounter<T extends UnsignedType>(
  type: T,
  counterLen: number,
  perInput: number,
  perOutput: number,
  isLE = false
) {
  return <M extends Segs & PadCounterReq<T>, F extends FnRegistry>(mod: Module<M, F>) =>
    mod
      .batchFn(
        'processOutBlocks',
        { lanes: getLanes(type), perThread: MIN_PER_THREAD },
        ['u32', 'u32', 'u32'],
        (f, lanes, batchPos, _perBatch, maxBlocks, _outBlockLen, _isLast) => {
          const { state } = f.memory.state.lanes(lanes)[batchPos];
          const S = state.get();
          const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, S.length).lanes(lanes)[
            batchPos
          ];
          buffer[0].set(S);
        }
      )
      .fn(
        'resetBuffer',
        ['u32', 'u32', 'u32', 'u32', 'u32'],
        'void',
        (f, batchPos, batchLen, maxWritten, _blockLen, maxBlocks) => {
          const { u32 } = f.types;
          f.doN([], batchLen, (cnt) => {
            f.memory.buffer
              .reshape(batchPos, maxBlocks, perOutput)
              [u32.add(batchPos, cnt)].as8()
              .range(0, maxWritten)
              .fill(0);
            return [];
          });
        }
      )
      .fn(
        'padding',
        ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
        'u32',
        (f, batchPos, take, maxBlocks, left, blockLen, _suffix) => {
          const { u32, u64 } = f.types;
          const { counter } = f.memory.state[batchPos];
          const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, perInput)[batchPos];
          buffer.as8().range(take, blockLen).fill(0, u32.add(left, blockLen));
          // input[msgLen] ^= 0x80 (either last of current block or next block)
          buffer.as8()[take].mut.xor(u32.const(0x80));
          const fits = u32.ge(left, u32.const(counterLen + 1)); // 1 is suffix here
          const paddingBlocks = u32.select(fits, u32.const(0), u32.const(1)); // fits ? 0 : 1
          const endOfBlock = u32.add(take, left, u32.mul(paddingBlocks, blockLen));
          let total = u64.add(counter.get(), u64.fromN('u32', take)); // what we added here
          let bitLen = u64.mul(total, u64.const(_8n));
          if (!isLE) bitLen = u64.swapEndianness(bitLen);
          buffer.as8()[u32.sub(endOfBlock, u32.const(8))].write('u64', bitLen);
          return paddingBlocks;
        }
      );
}

// Single-call one-shot digest helper shared across hash modules (padding + compress + squeeze).
function digestFn() {
  return <M extends Segs, F extends FnRegistry>(mod: Module<M, F>) =>
    mod.fn(
      'digest',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f: any, length, maxBlocks, blockLen, suffix, outBlocks, maxOutBlocks, outBlockLen) => {
        const T = f.types.u32;
        const zero = T.const(0);
        const one = T.const(1);
        const blocks = T.div(T.add(length, T.sub(blockLen, one)), blockLen);
        const left = T.sub(T.mul(blocks, blockLen), length);
        const [pad] = f.functions.padding.call(zero, length, maxBlocks, left, blockLen, suffix);
        f.functions.processBlocks.call(
          zero,
          one,
          T.add(blocks, pad),
          maxBlocks,
          blockLen,
          one,
          left,
          pad,
          zero
        );
        f.ifElse(T.ne(outBlocks, zero), [], () => {
          f.functions.processOutBlocks.call(zero, one, outBlocks, maxOutBlocks, outBlockLen, one);
        });
      }
    );
}

export function genSha1<T extends UnsignedType>(type: T, opts?: { chunks?: number }) {
  const bufChunks = opts?.chunks ?? CHUNKS;
  const rounds = 80;
  const counterLen = 8;
  const memType = toGeneric<UnsignedType, T>(type);
  const sha1Block = <G = unknown>(
    T: GetOps<UnsignedType, G> & OpsFnForType<UnsignedType, Val<UnsignedType, G>, Shift, any>,
    S: Val<UnsignedType, G>[],
    W: Val<UnsignedType, G>[]
  ): Val<UnsignedType, G>[] => {
    let [A, B, C, D, E] = S;
    const prev = [A, B, C, D, E];
    // 16-word rolling message schedule keeps register pressure low and schedules E+K+W off the critical path.
    for (let i = 0; i < rounds; i++) {
      const idx = i & 15;
      if (i >= 16) {
        W[idx] = T.rotl(
          T.xor(T.xor(W[(i - 3) & 15], W[(i - 8) & 15]), T.xor(W[(i - 14) & 15], W[idx])),
          1
        );
      }
      let F, K;
      if (i < 20) {
        F = Chi(T, B, C, D);
        K = 0x5a827999;
      } else if (i < 40) {
        F = T.xor(B, C, D);
        K = 0x6ed9eba1;
      } else if (i < 60) {
        F = Maj(T, B, C, D);
        K = 0x8f1bbcdc;
      } else {
        F = T.xor(B, C, D);
        K = 0xca62c1d6;
      }
      const T1 = T.add(T.add(T.add(E, T.const(K)), W[idx]), T.add(T.rotl(A, 5), F));
      E = D;
      D = C;
      C = T.rotl(B, 30);
      B = A;
      A = T1;
    }
    return [A, B, C, D, E].map((v, idx) => T.add(v, prev[idx]));
  };
  const mod = new Module('sha1')
    .batchMem('state', struct({ counter: 'u64', state: array(memType, {}, 5) }))
    .mem('buffer', array(memType, { swapEndianness: true }, bufChunks, 16))
    .use(padCounter(type, counterLen, 16, 5))
    .fn('_sha1Block', ['u32', 'u32', 'u32'], 'void', (f, stateIdx, bufIdx, blocks) => {
      if (!f.flags.native64bit) return;
      const { u32 } = f.types;
      const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const st = f.memory.state[stateIdx].state;
      const [S] = f.doN1([st.get()], blocks, (i, S) => {
        const W = readMSG(f, f.memory.buffer[u32.add(bufIdx, i)]);
        return [sha1Block(T as any, S as any, W as any) as any];
      });
      st.set(S);
    })
    .fn(
      'reset',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, maxWritten, blockLen, maxBlocks) => {
        f.memory.state.range(batchPos, batchLen).as8().zero();
        f.functions.resetBuffer.call(batchPos, batchLen, maxWritten, blockLen, maxBlocks);
      }
    )
    .batchFn(
      'processBlocks',
      { lanes: getLanes(type), perThread: HASH_PER_THREAD, split: true },
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      (f, lanes, batchPos, perBatch, maxBlocks, blockLen, _isLast, _left, _padBlocks, bufOff) => {
        const blocks = perBatch;
        const { u32 } = f.types;
        const u64 = f.getType('u64', lanes);
        const { state, counter } = f.memory.state.lanes(lanes)[batchPos];
        const blockLen64 = u64.fromN('u32', blockLen);
        let cnt = counter.get();
        if (lanes === 1 && f.flags.native64bit) {
          f.functions._sha1Block.call(
            batchPos,
            u32.add(u32.mul(batchPos, maxBlocks), bufOff),
            blocks
          );
          counter.set(u64.add(cnt, u64.mul(u64.fromN('u32', blocks), blockLen64)));
          return;
        }
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 16).lanes(lanes)[batchPos];
        const T = f.getTypeGeneric<UnsignedType, T>(type, lanes);
        let S = state.get();
        [cnt, S] = f.doN1([cnt, S], blocks, (chunkPos, cnt, S) => {
          const W = readMSG(f, buffer[u32.add(bufOff, chunkPos)]);
          cnt = u64.add(cnt, blockLen64);
          if (lanes === 1) return [cnt, sha1Block(T as any, S as any, W as any) as any];
          // Compact 4-round rolled SIMD loop (20 iters = 80 rounds, zero K table needed).
          const prev = [...S];
          const [curS] = f.doN([S as any, W as any], 20, (iter, sIn, wIn) => {
            const w: any[] = f.ifElse(u32.ge(iter, u32.const(4)), wIn as any[], (...wc: any[]) => {
              const nw = [...wc];
              for (let j = 0; j < 4; j++) {
                nw[j] = T.rotl(
                  T.xor(T.xor(nw[(j + 13) & 15], nw[(j + 8) & 15]), T.xor(nw[(j + 2) & 15], nw[j])),
                  1
                );
              }
              return nw;
            });
            const lt5 = u32.lt(iter, u32.const(5));
            const lt10 = u32.lt(iter, u32.const(10));
            const lt15 = u32.lt(iter, u32.const(15));
            const isG2 = u32.and(u32.eqz(lt10), lt15);
            const kScalar = u32.select(
              lt5,
              u32.const(0x5a827999),
              u32.select(
                lt10,
                u32.const(0x6ed9eba1),
                u32.select(lt15, u32.const(0x8f1bbcdc), u32.const(0xca62c1d6))
              )
            );
            const K = (T as any).splat(kScalar);
            let [A, B, C, D, E] = sIn;
            for (let j = 0; j < 4; j++) {
              const fChi = Chi(T as any, B, C, D);
              const fXor = T.xor(B, C, D);
              const fMaj = Maj(T as any, B, C, D);
              const F = T.select(lt5, fChi, T.select(isG2, fMaj, fXor));
              const T1 = T.add(T.add(T.add(E, K), w[j]), T.add(T.rotl(A, 5), F));
              E = D;
              D = C;
              C = T.rotl(B, 30);
              B = A;
              A = T1;
            }
            return [
              [A, B, C, D, E],
              [...w.slice(4), ...w.slice(0, 4)],
            ];
          });
          return [cnt, curS.map((v: any, idx: number) => T.add(v, prev[idx]))];
        });
        counter.set(cnt);
        state.set(S);
      }
    )
    .fn('digestShort', ['u32', 'u32', 'u32', 'u32'], 'void', (f, len) => {
      if (!f.flags.native64bit) return;
      const { u32 } = f.types;
      const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const buf0 = f.memory.buffer[0];
      buf0
        .as8()
        .range(len, u32.sub(u32.const(64), len))
        .zero();
      buf0.as8()[len].set(u32.const(0x80));
      buf0[15].set(T.fromN('u32', u32.shl(len, 3)));
      const st0 = f.memory.state[0].state;
      st0.set(Array.from(constants.SHA1_IV, (v) => T.const(v as any)) as any);
      f.functions._sha1Block.call(u32.const(0), u32.const(0), u32.const(1));
      const out = st0.get();
      for (let i = 0; i < 5; i++) buf0[i].set(out[i]);
      st0.as8().zero();
    })
    .use(digestFn());
  return mod;
}

export function genSha2<T extends UnsignedType>(
  type: T,
  opts: { K: any; rounds: number; shifts: number[]; chunks?: number }
) {
  const { K: K2, rounds, shifts, chunks: bufChunks = CHUNKS } = opts;
  const is32 = type.startsWith('u32');
  const counterLen = is32 ? 8 : 16;
  const memType = toGeneric<UnsignedType, T>(type);
  const sha2Block = <G = unknown>(
    T: GetOps<UnsignedType, G> & OpsFnForType<UnsignedType, Val<UnsignedType, G>, Shift, any>,
    S: Val<UnsignedType, G>[],
    W: Val<UnsignedType, G>[],
    K: Val<UnsignedType, G>[],
    SH: number[]
  ): Val<UnsignedType, G>[] => {
    let [A, B, C, D, E, F, G, H] = S;
    const prev = [A, B, C, D, E, F, G, H];
    // 16-word rolling message schedule + (H + K + W)-first critical-path scheduling.
    for (let i = 0; i < rounds; i++) {
      const idx = i & 15;
      if (i >= 16) {
        const W15 = W[(i - 15) & 15];
        const W2 = W[(i - 2) & 15];
        const s0 = T.xor(T.rotr(W15, SH[0]), T.rotr(W15, SH[1]), T.shr(W15, SH[2]));
        const s1 = T.xor(T.rotr(W2, SH[3]), T.rotr(W2, SH[4]), T.shr(W2, SH[5]));
        W[idx] = T.add(T.add(W[idx], W[(i - 7) & 15]), T.add(s0, s1));
      }
      const t1Base = T.add(T.add(H, K[i]), W[idx]);
      const sigma1 = T.xor(T.rotr(E, SH[6]), T.rotr(E, SH[7]), T.rotr(E, SH[8]));
      const T1 = T.add(t1Base, T.add(sigma1, Chi(T, E, F, G)));
      const sigma0 = T.xor(T.rotr(A, SH[9]), T.rotr(A, SH[10]), T.rotr(A, SH[11]));
      const T2 = T.add(sigma0, Maj(T, A, B, C));
      H = G;
      G = F;
      F = E;
      E = T.add(D, T1);
      D = C;
      C = B;
      B = A;
      A = T.add(T1, T2);
    }
    return [A, B, C, D, E, F, G, H].map((v, idx) => T.add(v, prev[idx]));
  };
  const mod = new Module('sha2')
    .mem('constants', array(memType, {}, rounds))
    .batchMem('state', struct({ counter: 'u64', state: array(memType, {}, 8) }))
    .mem('buffer', array(memType, { swapEndianness: true }, bufChunks, 16))
    .use(padCounter(type, counterLen, 16, 8))
    .fn('_initK', [], 'void', (f) => {
      if (!f.flags.native64bit) return;
      const T1 = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const c0 = f.flags.threads
        ? (f.memory.constants[0] as any).atomics.load()
        : f.memory.constants[0].get();
      f.ifElse(T1.eqz(c0) as any, [], () => {
        for (let i = rounds - 1; i >= 1; i--) f.memory.constants[i].set(T1.const(K2[i]));
        const k0 = T1.const(K2[0]);
        if (f.flags.threads) (f.memory.constants[0] as any).atomics.store(k0);
        else f.memory.constants[0].set(k0);
      });
    })
    .fn('_sha2Block', ['u32', 'u32', 'u32'], 'void', (f, stateIdx, bufIdx, blocks) => {
      if (!f.flags.native64bit) return;
      const { u32 } = f.types;
      const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const SH = shifts.map((i) => i);
      f.functions._initK.call();
      const sixteenRounds = (
        s: any[],
        wIn: any[],
        baseIdx: number | Val<'u32'>,
        expand: boolean
      ): [any[], any[]] => {
        let [A, B, C, D, E, F, G, H] = s;
        const w = [...wIn];
        for (let j = 0; j < 16; j++) {
          if (expand) {
            const W15 = w[(j + 1) & 15];
            const W2 = w[(j + 14) & 15];
            const s0 = T.xor(T.rotr(W15, SH[0]), T.rotr(W15, SH[1]), T.shr(W15, SH[2]));
            const s1 = T.xor(T.rotr(W2, SH[3]), T.rotr(W2, SH[4]), T.shr(W2, SH[5]));
            w[j] = T.add(T.add(w[j], w[(j + 9) & 15]), T.add(s0, s1));
          }
          const kVal =
            typeof baseIdx === 'number'
              ? T.const(K2[baseIdx + j])
              : f.memory.constants[j === 0 ? baseIdx : u32.add(baseIdx, u32.const(j))].get();
          const t1Base = T.add(T.add(H, kVal), w[j]);
          const sigma1 = T.xor(T.rotr(E, SH[6]), T.rotr(E, SH[7]), T.rotr(E, SH[8]));
          const T1 = T.add(t1Base, T.add(sigma1, Chi(T as any, E, F, G)));
          const sigma0 = T.xor(T.rotr(A, SH[9]), T.rotr(A, SH[10]), T.rotr(A, SH[11]));
          const T2 = T.add(sigma0, Maj(T as any, A, B, C));
          H = G;
          G = F;
          F = E;
          E = T.add(D, T1);
          D = C;
          C = B;
          B = A;
          A = T.add(T1, T2);
        }
        return [[A, B, C, D, E, F, G, H], w];
      };
      const st = f.memory.state[stateIdx].state;
      const [S] = f.doN1([st.get()], blocks, (i, S) => {
        const W = readMSG(f, f.memory.buffer[u32.add(bufIdx, i)]);
        const prev = [...S];
        // Rounds 0..15 (no message expansion, immediate K) + 16-round loop for 16..rounds-1
        // (16 divides both 8-word state and 16-word W, so zero rotation copies across iterations).
        const [s16, w16] = sixteenRounds(S as any, W as any, 0, false);
        const [curS] = f.doN([s16, w16], (rounds - 16) / 16, (iter, s, w) =>
          sixteenRounds(s, w, u32.add(u32.const(16), u32.shl(iter, 4)), true)
        );
        return [curS.map((v: any, idx: number) => T.add(v, prev[idx])) as any];
      });
      st.set(S);
    })
    .fn(
      'reset',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, maxWritten, blockLen, maxBlocks) => {
        f.memory.state.range(batchPos, batchLen).as8().zero();
        f.functions.resetBuffer.call(batchPos, batchLen, maxWritten, blockLen, maxBlocks);
      }
    )
    .batchFn(
      'processBlocks',
      {
        lanes: getLanes(type),
        perThread: HASH_PER_THREAD,
        simdPrefer: type !== 'u64',
        split: true,
      },
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      (f, lanes, batchPos, perBatch, maxBlocks, blockLen, _isLast, _left, _padBlocks, bufOff) => {
        const blocks = perBatch;
        const { u32 } = f.types;
        const { state, counter } = f.memory.state.lanes(lanes)[batchPos];
        const u64T = f.getType('u64', lanes);
        const blockLen64 = u64T.fromN('u32', blockLen);
        let cnt = counter.get();
        // On WASM scalar path, process the full block run in one _sha2Block call (state stays in registers).
        if (lanes === 1 && f.flags.native64bit) {
          f.functions._sha2Block.call(
            batchPos,
            u32.add(u32.mul(batchPos, maxBlocks), bufOff),
            blocks
          );
          counter.set(u64T.add(cnt, u64T.mul(u64T.fromN('u32', blocks), blockLen64)));
          return;
        }
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 16).lanes(lanes)[batchPos];
        const T = f.getTypeGeneric<UnsignedType, T>(type, lanes);
        let S = state.get();
        const SH = shifts.map((i) => i);
        // For SIMD multi-lane processing, use a 4-round rolled loop backed by a lazy-initialized
        // K constant table to keep WASM bundle size compact while preserving full throughput.
        if (lanes > 1) f.functions._initK.call();
        const K = lanes === 1 ? Array.from(K2).map((i: any) => T.const(i)) : [];
        const fourRounds = (curS: any[], curW: any[], iter: Val<'u32'>): [any[], any[]] => {
          // Expand W[0..3] in-place for rounds 16..rounds-1 (iter >= 4).
          const w = f.ifElse(u32.ge(iter, u32.const(4)), curW, (...wIn) => {
            const nw = [...wIn];
            for (let j = 0; j < 4; j++) {
              const W15 = nw[(j + 1) & 15];
              const W2 = nw[(j + 14) & 15];
              const s0 = T.xor(T.rotr(W15, SH[0]), T.rotr(W15, SH[1]), T.shr(W15, SH[2]));
              const s1 = T.xor(T.rotr(W2, SH[3]), T.rotr(W2, SH[4]), T.shr(W2, SH[5]));
              nw[j] = T.add(T.add(nw[j], nw[(j + 9) & 15]), T.add(s0, s1));
            }
            return nw;
          });
          let [A, B, C, D, E, F, G, H] = curS;
          const baseIdx = u32.shl(iter, 2);
          for (let j = 0; j < 4; j++) {
            const kIdx = j === 0 ? baseIdx : u32.add(baseIdx, u32.const(j));
            const kVal = (T as any).splat(f.memory.constants[kIdx].get());
            const t1Base = T.add(T.add(H, kVal), w[j]);
            const sigma1 = T.xor(T.rotr(E, SH[6]), T.rotr(E, SH[7]), T.rotr(E, SH[8]));
            const T1 = T.add(t1Base, T.add(sigma1, Chi(T as any, E, F, G)));
            const sigma0 = T.xor(T.rotr(A, SH[9]), T.rotr(A, SH[10]), T.rotr(A, SH[11]));
            const T2 = T.add(sigma0, Maj(T as any, A, B, C));
            H = G;
            G = F;
            F = E;
            E = T.add(D, T1);
            D = C;
            C = B;
            B = A;
            A = T.add(T1, T2);
          }
          return [
            [A, B, C, D, E, F, G, H],
            [...w.slice(4), ...w.slice(0, 4)],
          ];
        };
        [cnt, S] = f.doN1([cnt, S], blocks, (chunkPos, cnt, S) => {
          const W = readMSG(f, buffer[u32.add(bufOff, chunkPos)]);
          cnt = u64T.add(cnt, blockLen64);
          if (lanes === 1) {
            return [cnt, sha2Block(T as any, S as any, W as any, K as any, SH) as any];
          }
          const prev = [...S];
          const [curS] = f.doN([S as any, W as any], rounds / 4, (iter, s, w) =>
            fourRounds(s, w, iter)
          );
          return [cnt, curS.map((v: any, idx: number) => T.add(v, prev[idx]))];
        });
        counter.set(cnt);
        state.set(S);
      }
    )
    .fn('pbkdf2Chunk', ['u32'], 'void', (f, iters) => {
      // Inner PBKDF2-HMAC-SHA256/512 loop completely inside WASM:
      // state[0].state = ipad midstate (native), buffer[1][0..7] = opad midstate (native),
      // buffer[0][0..7] = U (BE), buffer[0][8..15] = T accumulator (BE).
      // On 32-bit JS targets, keep SHA-512 bundle size compact (JS falls back to generic HMAC).
      if (!is32 && !f.flags.native64bit) return;
      const { u32 } = f.types;
      const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const ipad = f.memory.state[0].state.get();
      // buffer has swapEndianness: true; undo it once before the loop for native-endian opad state.
      const opad = f.memory.buffer[1]
        .get()
        .slice(0, 8)
        .map((w: any) => T.swapEndianness(w));
      const buf0 = f.memory.buffer[0].get();
      const padMarker = T.const((is32 ? 0x80000000 : BigInt('0x8000000000000000')) as any);
      const zeroW = T.const((is32 ? 0 : _0n) as any);
      // Total hashed bytes per HMAC step: blockLen + outputLen (64+32=96B=768b, 128+64=192B=1536b).
      const bitLen = T.const((is32 ? 768 : BigInt(1536)) as any);
      if (f.flags.native64bit) {
        const z0 = u32.const(0);
        const one = u32.const(1);
        // _sha2Block uses readMSG (which clears buffer[0] on read), so clear [9..14] once
        // before iteration 0 and re-write padMarker/bitLen before each _sha2Block call.
        for (let i = 9; i < 15; i++) f.memory.buffer[0][i].set(zeroW);
        const [tOut] = f.doN1([buf0.slice(8, 16)], iters, (_cnt, Tacc) => {
          f.memory.buffer[0][8].set(padMarker);
          f.memory.buffer[0][15].set(bitLen);
          f.memory.state[0].state.set(ipad);
          f.functions._sha2Block.call(z0, z0, one);
          const inner = f.memory.state[0].state.get();
          for (let i = 0; i < 8; i++) f.memory.buffer[0][i].set(inner[i]);
          f.memory.buffer[0][8].set(padMarker);
          f.memory.buffer[0][15].set(bitLen);
          f.memory.state[0].state.set(opad);
          f.functions._sha2Block.call(z0, z0, one);
          const nextU = f.memory.state[0].state.get();
          for (let i = 0; i < 8; i++) f.memory.buffer[0][i].set(nextU[i]);
          return [Tacc.map((v: any, idx: number) => T.xor(v, nextU[idx]))];
        });
        f.memory.state[0].state.set(ipad);
        for (let i = 0; i < 8; i++) f.memory.buffer[0][8 + i].set(tOut[i]);
        return;
      }
      const K = Array.from(K2).map((i: any) => T.const(i));
      const SH = shifts.map((i) => i);
      const [uOut, tOut] = f.doN1([buf0.slice(0, 8), buf0.slice(8, 16)], iters, (_cnt, U, Tacc) => {
        const wIn = [...U, padMarker, zeroW, zeroW, zeroW, zeroW, zeroW, zeroW, bitLen];
        const inner = sha2Block(T as any, ipad as any, wIn as any, K as any, SH) as any;
        const wOut = [...inner, padMarker, zeroW, zeroW, zeroW, zeroW, zeroW, zeroW, bitLen];
        const nextU = sha2Block(T as any, opad as any, wOut as any, K as any, SH) as any;
        const nextT = Tacc.map((v: any, idx: number) => T.xor(v, nextU[idx]));
        return [nextU, nextT];
      });
      f.memory.buffer[0].set([...uOut, ...tOut]);
    })
    .fn('digestShort', ['u32', 'u32', 'u32', 'u32'], 'void', (f, len) => {
      if (!f.flags.native64bit) return;
      const { u32, u64 } = f.types;
      const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const blkBytes = is32 ? 64 : 128;
      const buf0 = f.memory.buffer[0];
      buf0
        .as8()
        .range(len, u32.sub(u32.const(blkBytes), len))
        .zero();
      buf0.as8()[len].set(u32.const(0x80));
      buf0[15].set(
        is32 ? T.fromN('u32', u32.shl(len, 3)) : T.fromN('u64', u64.shl(u64.fromN('u32', len), 3))
      );
      const ivSrc = is32 ? Array.from(constants.SHA256_IV) : constants.B2B_IV_U64;
      f.memory.state[0].state.set(ivSrc.map((v) => T.const(v as any)) as any);
      f.functions._sha2Block.call(u32.const(0), u32.const(0), u32.const(1));
      const out = f.memory.state[0].state.get();
      for (let i = 0; i < 8; i++) buf0[i].set(out[i]);
      f.memory.state[0].state.as8().zero();
    })
    .use(digestFn());
  return mod;
}

// Precompute FIPS-202 Rho+Pi source lane and rotation angle for each destination lane 0..24.
const KECCAK_PI_SRC = /* @__PURE__ */ (() => {
  const src = new Uint8Array(25);
  let cur = 1;
  for (let k = 0; k < 24; k++) {
    const dst = constants.SHA3_PI2[k];
    src[dst] = cur;
    cur = dst;
  }
  return src;
})();
const KECCAK_PI_ROT = /* @__PURE__ */ (() => {
  const rot = new Uint8Array(25);
  for (let k = 0; k < 24; k++) rot[constants.SHA3_PI2[k]] = constants.SHA3_ROTL[k];
  return rot;
})();
// 6 complemented lanes (XKCP / Bertoni et al.): reduces Chi NOTs from 25/round to 5/round.
const KECCAK_COMP_LANES = [1, 7, 8, 14, 17, 22] as const;

function keccakFn<T extends UnsignedType>(
  f: Pick<Scope, 'types' | 'flags' | 'getTypeGeneric' | 'doN1'> & {
    memory: { rc: { [index: symbol]: { get(): Val<'u64'> } } };
  },
  type: T,
  S: Val<any, T>[],
  rounds: number,
  lanes: number
) {
  const { u32 } = f.types;
  const T = f.getTypeGeneric<UnsignedType, T>(type, lanes);
  const useAndnot = lanes > 1;
  const A = [...S];
  if (!useAndnot) {
    for (const idx of KECCAK_COMP_LANES) A[idx] = T.not(A[idx]);
  }
  // Initial column parities C[0..4]; subsequent rounds accumulate next C[0..4] inline during Chi.
  const C0 = [0, 1, 2, 3, 4].map((x) => T.xor(A[x], A[x + 5], A[x + 10], A[x + 15], A[x + 20]));
  const oneRound = (
    S: Val<any, T>[],
    C: Val<any, T>[],
    rc: Val<any, T>
  ): [Val<any, T>[], Val<any, T>[]] => {
    const D = [0, 1, 2, 3, 4].map((x) => T.xor(C[(x + 4) % 5], T.rotl(C[(x + 1) % 5], 1)));
    const lane = (dst: number) => {
      const src = KECCAK_PI_SRC[dst];
      const rot = KECCAK_PI_ROT[dst];
      const v = T.xor(S[src], D[src % 5]);
      return rot ? T.rotl(v, rot) : v;
    };
    const N = new Array(25);
    const nextC = new Array(5);

    if (useAndnot) {
      // WASM SIMD128 has native 1-op v128.andnot (a & ~b), so standard Chi needs 0 NOTs and 0 entry/exit inversions.
      for (let y = 0; y < 5; y++) {
        const base = y * 5;
        const e0 = lane(base),
          e1 = lane(base + 1),
          e2 = lane(base + 2),
          e3 = lane(base + 3),
          e4 = lane(base + 4);
        N[base] = y === 0 ? T.xor(e0, T.andnot(e2, e1), rc) : T.xor(e0, T.andnot(e2, e1));
        N[base + 1] = T.xor(e1, T.andnot(e3, e2));
        N[base + 2] = T.xor(e2, T.andnot(e4, e3));
        N[base + 3] = T.xor(e3, T.andnot(e0, e4));
        N[base + 4] = T.xor(e4, T.andnot(e1, e0));
        if (y === 0) for (let x = 0; x < 5; x++) nextC[x] = N[x];
        else for (let x = 0; x < 5; x++) nextC[x] = T.xor(nextC[x], N[base + x]);
      }
      return [N, nextC];
    }

    // Plane 0 (y=0): 1 NOT (~e2 shared by lanes 1 and 2)
    {
      const e0 = lane(0),
        e1 = lane(1),
        e2 = lane(2),
        e3 = lane(3),
        e4 = lane(4);
      const ne2 = T.not(e2);
      N[0] = T.xor(e0, T.and(e1, e2), rc);
      N[1] = T.xor(e1, T.and(ne2, e3));
      N[2] = T.xor(ne2, T.or(e3, e4));
      N[3] = T.xor(e3, T.and(e4, e0));
      N[4] = T.xor(e4, T.or(e0, e1));
      for (let x = 0; x < 5; x++) nextC[x] = N[x];
    }
    // Plane 1 (y=1): 1 NOT (~e3)
    {
      const e0 = lane(5),
        e1 = lane(6),
        e2 = lane(7),
        e3 = lane(8),
        e4 = lane(9);
      N[5] = T.xor(e0, T.and(e1, e2));
      N[6] = T.xor(e1, T.or(e2, e3));
      N[7] = T.xor(e2, T.or(T.not(e3), e4));
      N[8] = T.xor(e3, T.and(e4, e0));
      N[9] = T.xor(e4, T.or(e0, e1));
      for (let x = 0; x < 5; x++) nextC[x] = T.xor(nextC[x], N[5 + x]);
    }
    // Plane 2 (y=2): 1 NOT (~e0)
    {
      const e0 = lane(10),
        e1 = lane(11),
        e2 = lane(12),
        e3 = lane(13),
        e4 = lane(14);
      N[10] = T.xor(e0, T.and(e1, e2));
      N[11] = T.xor(e1, T.or(e2, e3));
      N[12] = T.xor(e2, T.and(e3, e4));
      N[13] = T.xor(e3, T.or(e4, T.not(e0)));
      N[14] = T.xor(e4, T.or(e0, e1));
      for (let x = 0; x < 5; x++) nextC[x] = T.xor(nextC[x], N[10 + x]);
    }
    // Plane 3 (y=3): 1 NOT (~e3)
    {
      const e0 = lane(15),
        e1 = lane(16),
        e2 = lane(17),
        e3 = lane(18),
        e4 = lane(19);
      N[15] = T.xor(e0, T.or(e1, e2));
      N[16] = T.xor(e1, T.and(e2, T.not(e3)));
      N[17] = T.xor(e2, T.and(e3, e4));
      N[18] = T.xor(e3, T.or(e4, e0));
      N[19] = T.xor(e4, T.and(e0, e1));
      for (let x = 0; x < 5; x++) nextC[x] = T.xor(nextC[x], N[15 + x]);
    }
    // Plane 4 (y=4): 1 NOT (~e3)
    {
      const e0 = lane(20),
        e1 = lane(21),
        e2 = lane(22),
        e3 = lane(23),
        e4 = lane(24);
      N[20] = T.xor(e0, T.and(e1, e2));
      N[21] = T.xor(e1, T.or(e2, T.not(e3)));
      N[22] = T.xor(e2, T.or(e3, e4));
      N[23] = T.xor(e3, T.and(e4, e0));
      N[24] = T.xor(e4, T.or(e0, e1));
      for (let x = 0; x < 5; x++) nextC[x] = T.xor(nextC[x], N[20 + x]);
    }
    return [N, nextC];
  };
  const [out] = f.doN1([A, C0], u32.const(rounds), (r, S, C) =>
    oneRound(S, C, T.fromN('u64', f.memory.rc[r].get()))
  );
  if (!useAndnot) {
    for (const idx of KECCAK_COMP_LANES) out[idx] = T.not(out[idx]);
  }
  return [out];
}

function keccakBlockLenCb<T>(
  f: Pick<Scope, 'types' | 'block' | 'brIf'>,
  S: T[],
  blockLen: Val<'u32'>,
  cb: (S: any, i: number) => void
): T[] {
  const { u32 } = f.types;
  // TODO: just select on whole state? We have 24 rounds of complex stuff later,
  // doesn't matter what we do during the start. Possible blockLens
  // in u32: 72, 104, 136, 144, 168
  // in u64: 9, 13, 17, 18, 21
  // FIPS 202's Keccak[1600] users here only expose rates 72/104/136/144/168 bytes,
  // so this callback ladder touches exactly the first 9/13/17/18/21 u64 lanes.
  return f.block(S, (...S) => {
    for (let i = 0; i < 9; i++) cb(S, i);
    f.brIf(0, u32.eq(blockLen, u32.const(72)), ...S);
    for (let i = 9; i < 13; i++) cb(S, i);
    f.brIf(0, u32.eq(blockLen, u32.const(104)), ...S);
    for (let i = 13; i < 17; i++) cb(S, i);
    f.brIf(0, u32.eq(blockLen, u32.const(136)), ...S);
    for (let i = 17; i < 18; i++) cb(S, i);
    f.brIf(0, u32.eq(blockLen, u32.const(144)), ...S);
    for (let i = 18; i < 21; i++) cb(S, i);
    f.brIf(0, u32.eq(blockLen, u32.const(168)), ...S);
    return S;
  }) as T[];
}

export function genKeccak<T extends UnsignedType>(
  type: T,
  opts: { rounds: number; chunks?: number }
) {
  const { rounds, chunks: bufChunks = CHUNKS } = opts;
  const rcSlice = constants.SHA3_IOTA.slice(constants.SHA3_IOTA.length - rounds);
  const memType = toGeneric<UnsignedType, T>(type);
  const mod = new Module(`keccakF${rounds}`)
    .mem('rc', array('u64', {}, rounds))
    .batchMem(
      'state',
      struct({
        counter: 'u64',
        state: array(memType, {}, 25),
      })
    )
    // NOTE: we cannot use nd-array here, since chunk size depends on blockLen
    .mem('buffer', array(memType, {}, bufChunks * 25))
    .fn('initKeccak', [], 'void', (f) => {
      const { u64 } = f.types;
      // Lazy-init rc once per module instance (rcSlice[0] !== 0n; reset does not clear rc).
      f.ifElse(u64.eqz(f.memory.rc[0].get()), [], () => {
        for (let i = 0; i < rcSlice.length; i++) f.memory.rc[i].set(u64.const(rcSlice[i]));
      });
    })
    // Share a single scalar Keccak-f and a single SIMD Keccak-f across processBlocks, processOutBlocks, and digestShort.
    .fn('_keccakF1', ['u32'], 'void', (f, pos) => {
      const st = f.memory.state[pos].state;
      const [out] = keccakFn(f, type, st.get(), rounds, 1);
      st.set(out);
    })
    .fn('_keccakF4', ['u32'], 'void', (f, pos) => {
      if (!f.flags.nativeSIMD) return;
      const lanes = getLanes(type);
      const st = f.memory.state.lanes(lanes)[pos].state;
      const [out] = keccakFn(f, type, st.get(), rounds, lanes);
      st.set(out);
    })
    .fn(
      'reset',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, maxWritten, blockLen, maxBlocks) => {
        const { u32 } = f.types;
        f.memory.state.range(batchPos, batchLen).as8().zero();
        const perBlock = u32.div(blockLen, u32.const(8));
        f.doN([], batchLen, (cnt) => {
          f.memory.buffer
            .reshape(batchPos, maxBlocks, perBlock)
            [u32.add(batchPos, cnt)].as8()
            .range(0, maxWritten)
            .fill(0);
          return [];
        });
      }
    )
    .batchFn(
      'processBlocks',
      { lanes: getLanes(type), perThread: HASH_PER_THREAD, split: true },
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      (f, lanes, batchPos, perBatch, maxBlocks, blockLen, _isLast, _left, _padBlocks, bufOff) => {
        const blocks = perBatch;
        const { u32 } = f.types;
        const T = f.getTypeGeneric<UnsignedType, T>(type, lanes);
        const items = u32.div(blockLen, u32.const(8)); // how many u64 items in block?
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, items).lanes(lanes)[batchPos];
        const { state } = f.memory.state.lanes(lanes)[batchPos];
        f.doN1([], blocks, (chunkPos) => {
          const bIdx = u32.add(bufOff, chunkPos);
          if (lanes === 1) {
            const S = keccakBlockLenCb(f, state.get(), blockLen, (S, i) => {
              S[i] = T.xor(S[i], readMSG(f, buffer[bIdx][i]));
            });
            state.set(S);
            f.functions._keccakF1.call(batchPos);
          } else {
            f.doN([], items, (i) => {
              state[i].mut.xor(readMSG(f, buffer[bIdx][i]));
              return [];
            });
            f.functions._keccakF4.call(batchPos);
          }
          return [];
        });
      }
    )
    .fn(
      'padding',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, batchPos, take, maxBlocks, left, blockLen, suffix) => {
        const { u32 } = f.types;
        const items = u32.div(blockLen, u32.const(8)); // how many u64 items in block?
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, items)[batchPos];
        // FIPS 202 Keccak[c] uses pad10*1 after the domain suffix only; unlike the
        // SHA/MD builders, there is no encoded message-length word in the final block here.
        buffer.as8().range(take, blockLen).fill(0, u32.add(left, blockLen)); // left + blockLen?
        // input[msgLen] ^= suffix (either last of current block or next block)
        buffer.as8()[take].mut.xor(suffix);
        // if msb + left==1 -> add padding block
        const noMSB = u32.eqz(u32.and(suffix, u32.const(0x80)));
        // if MSB need 2 bytes, otherwise 1
        const fits = u32.ge(left, u32.select(noMSB, u32.const(1), u32.const(2)));
        const paddingBlocks = u32.select(fits, u32.const(0), u32.const(1)); // fits ? 0 : 1
        const endOfBlock = u32.sub(
          u32.add(take, left, u32.mul(paddingBlocks, blockLen)),
          u32.const(1)
        );
        // input[blockLen-1] ^= 0x80
        buffer.as8()[endOfBlock].mut.xor(u32.const(0x80));
        return paddingBlocks;
      }
    )
    .batchFn(
      'processOutBlocks',
      { lanes: getLanes(type), perThread: MIN_PER_THREAD },
      ['u32', 'u32', 'u32'],
      (f, lanes, batchPos, perBatch, maxBlocks, outBlockLen, isLast) => {
        const blocks = perBatch;
        const { u32 } = f.types;
        const { state } = f.memory.state.lanes(lanes)[batchPos];
        // Number of u64 lanes to output per squeeze block
        const itemsOut = u32.div(outBlockLen, u32.const(8));
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, itemsOut).lanes(lanes)[
          batchPos
        ];
        f.doN1([], blocks, (cnt) => {
          if (lanes === 1) {
            const S = state.get();
            keccakBlockLenCb(f, S, outBlockLen, (_S, i) => {
              buffer[cnt][i].set(S[i]);
            });
          } else {
            f.doN([], itemsOut, (i) => {
              buffer[cnt][i].set(state[i].get());
              return [];
            });
          }
          const moreInCall = u32.lt(u32.add(cnt, u32.const(1)), blocks);
          const doPermAfter = u32.or(u32.eq(isLast, u32.const(0)), moreInCall);
          f.ifElse(doPermAfter, [], () => {
            if (lanes === 1) f.functions._keccakF1.call(batchPos);
            else f.functions._keccakF4.call(batchPos);
          });
          return [];
        });
      }
    )
    .fn(
      'digestShort',
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, len, blockLen, suffix, outWords) => {
        if (!f.flags.native64bit) return;
        const { u32 } = f.types;
        const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
        f.functions.initKeccak.call();
        const buf8 = f.memory.buffer.as8();
        buf8.range(len, u32.sub(blockLen, len)).zero();
        buf8[len].mut.xor(suffix);
        buf8[u32.sub(blockLen, u32.const(1))].mut.xor(u32.const(0x80));
        let S: Val<any, T>[] = new Array(25).fill(T.const(_0n));
        S = keccakBlockLenCb(f, S, blockLen, (S, i) => {
          S[i] = readMSG(f, f.memory.buffer[i]);
        });
        const st0 = f.memory.state[0].state;
        st0.set(S);
        f.functions._keccakF1.call(u32.const(0));
        const out = st0.get();
        f.block([], () => {
          for (let i = 0; i < 2; i++) f.memory.buffer[i].set(out[i]);
          f.brIf(0, u32.le(outWords, u32.const(2)));
          for (let i = 2; i < 4; i++) f.memory.buffer[i].set(out[i]);
          f.brIf(0, u32.le(outWords, u32.const(4)));
          for (let i = 4; i < 6; i++) f.memory.buffer[i].set(out[i]);
          f.brIf(0, u32.le(outWords, u32.const(6)));
          for (let i = 6; i < 8; i++) f.memory.buffer[i].set(out[i]);
        });
        st0.as8().zero();
      }
    )
    .use(digestFn());
  return mod;
}

export function genRipemd<T extends UnsignedType>(type: T, opts?: { chunks?: number }) {
  const bufChunks = opts?.chunks ?? CHUNKS;
  const counterLen = 8;
  const memType = toGeneric<UnsignedType, T>(type);
  const ripemdBlock = <G = unknown>(
    T: GetOps<UnsignedType, G> & OpsFnForType<UnsignedType, Val<UnsignedType, G>, Shift, any>,
    S: Val<UnsignedType, G>[],
    W: Val<UnsignedType, G>[]
  ): Val<UnsignedType, G>[] => {
    const prev = S;
    let [al, bl, cl, dl, el] = S;
    let [ar, br, cr, dr, er] = S;
    const ripemd_f = (
      group: number,
      x: Val<UnsignedType, G>,
      y: Val<UnsignedType, G>,
      z: Val<UnsignedType, G>
    ) => {
      if (group === 0) return T.xor(x, y, z);
      if (group === 1) return Chi(T, x, y, z);
      if (group === 2) return T.xor(T.or(x, T.not(y)), z);
      if (group === 3) return Chi(T, z, x, y);
      return T.xor(x, T.or(y, T.not(z)));
    };
    for (let group = 0; group < 5; group++) {
      const rGroup = 4 - group;
      const hbl = constants.RIPEMD160_Kl160[group];
      const hbr = constants.RIPEMD160_Kr160[group];
      const rl = constants.RIPEMD160_idxL[group];
      const rr = constants.RIPEMD160_idxR[group];
      const sl = constants.RIPEMD160_shiftsL160[group];
      const sr = constants.RIPEMD160_shiftsR160[group];
      for (let i = 0; i < 16; i++) {
        const lBase = hbl ? T.add(T.add(al, W[rl[i]]), T.const(hbl)) : T.add(al, W[rl[i]]);
        const rBase = hbr ? T.add(T.add(ar, W[rr[i]]), T.const(hbr)) : T.add(ar, W[rr[i]]);
        const tl = T.add(T.rotl(T.add(lBase, ripemd_f(group, bl, cl, dl)), sl[i]), el);
        const tr = T.add(T.rotl(T.add(rBase, ripemd_f(rGroup, br, cr, dr)), sr[i]), er);
        al = el;
        el = dl;
        dl = T.rotl(cl, 10);
        cl = bl;
        bl = tl;
        ar = er;
        er = dr;
        dr = T.rotl(cr, 10);
        cr = br;
        br = tr;
      }
    }
    return [
      T.add(prev[1], cl, dr),
      T.add(prev[2], dl, er),
      T.add(prev[3], el, ar),
      T.add(prev[4], al, br),
      T.add(prev[0], bl, cr),
    ];
  };
  const rmdIdxL = constants.RIPEMD160_idxL.flatMap((a) => Array.from(a));
  const rmdIdxR = constants.RIPEMD160_idxR.flatMap((a) => Array.from(a));
  const rmdShL = constants.RIPEMD160_shiftsL160.flatMap((a) => Array.from(a));
  const rmdShR = constants.RIPEMD160_shiftsR160.flatMap((a) => Array.from(a));
  const mod = new Module('ripemd')
    .mem(
      'constants',
      struct({
        idxL: array('u32', {}, 80),
        idxR: array('u32', {}, 80),
        shL: array('u32', {}, 80),
        shR: array('u32', {}, 80),
        kl: array('u32', {}, 5),
        kr: array('u32', {}, 5),
      })
    )
    .batchMem('state', struct({ counter: 'u64', state: array(memType, {}, 5) }))
    .mem('buffer', array(memType, {}, bufChunks, 16))
    .use(padCounter(type, counterLen, 16, 5, true))
    .fn('_initRmdK', [], 'void', (f) => {
      if (!f.flags.nativeSIMD) return;
      const { u32 } = f.types;
      // shL[0] === 11 !== 0 serves as the lazy-init sentinel.
      const s0 = f.flags.threads
        ? (f.memory.constants.shL[0] as any).atomics.load()
        : f.memory.constants.shL[0].get();
      f.ifElse(u32.eqz(s0), [], () => {
        for (let i = 0; i < 5; i++) {
          f.memory.constants.kl[i].set(u32.const(constants.RIPEMD160_Kl160[i]));
          f.memory.constants.kr[i].set(u32.const(constants.RIPEMD160_Kr160[i]));
        }
        for (let i = 0; i < 80; i++) {
          f.memory.constants.idxL[i].set(u32.const(rmdIdxL[i]));
          f.memory.constants.idxR[i].set(u32.const(rmdIdxR[i]));
          f.memory.constants.shR[i].set(u32.const(rmdShR[i]));
          if (i > 0) f.memory.constants.shL[i].set(u32.const(rmdShL[i]));
        }
        const first = u32.const(rmdShL[0]);
        if (f.flags.threads) (f.memory.constants.shL[0] as any).atomics.store(first);
        else f.memory.constants.shL[0].set(first);
      });
    })
    .fn('_ripemdBlock', ['u32', 'u32', 'u32'], 'void', (f, stateIdx, bufIdx, blocks) => {
      if (!f.flags.native64bit) return;
      const { u32 } = f.types;
      const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const st = f.memory.state[stateIdx].state;
      const [S] = f.doN1([st.get()], blocks, (i, S) => {
        const W = readMSG(f, f.memory.buffer[u32.add(bufIdx, i)]);
        return [ripemdBlock(T as any, S as any, W as any) as any];
      });
      st.set(S);
    })
    .fn(
      'reset',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, maxWritten, blockLen, maxBlocks) => {
        f.memory.state.range(batchPos, batchLen).as8().zero();
        f.functions.resetBuffer.call(batchPos, batchLen, maxWritten, blockLen, maxBlocks);
      }
    )
    .batchFn(
      'processBlocks',
      { lanes: getLanes(type), perThread: HASH_PER_THREAD, simdPrefer: false, split: true },
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      (f, lanes, batchPos, perBatch, maxBlocks, blockLen, _isLast, _left, _padBlocks, bufOff) => {
        const blocks = perBatch;
        const { u32 } = f.types;
        const u64 = f.getType('u64', lanes);
        const { state, counter } = f.memory.state.lanes(lanes)[batchPos];
        const blockLen64 = u64.fromN('u32', blockLen);
        let cnt = counter.get();
        if (lanes === 1 && f.flags.native64bit) {
          f.functions._ripemdBlock.call(
            batchPos,
            u32.add(u32.mul(batchPos, maxBlocks), bufOff),
            blocks
          );
          counter.set(u64.add(cnt, u64.mul(u64.fromN('u32', blocks), blockLen64)));
          return;
        }
        const T = f.getTypeGeneric<UnsignedType, T>(type, lanes);
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 16).lanes(lanes)[batchPos];
        if (lanes > 1) f.functions._initRmdK.call();
        let S = state.get();
        [cnt, S] = f.doN1([cnt, S], blocks, (chunkPos, cnt, S) => {
          const bIdx = u32.add(bufOff, chunkPos);
          cnt = u64.add(cnt, blockLen64);
          if (lanes === 1) {
            const W = readMSG(f, buffer[bIdx]);
            return [cnt, ripemdBlock(T as any, S as any, W as any) as any];
          }
          // Compact 1-round rolled SIMD loop (80 iters) using lazy constants table.
          const msgBuf = buffer[bIdx];
          const prev = [...S];
          const rmdF = (g: Val<'u32'>, x: any, y: any, z: any) => {
            const f0 = T.xor(x, y, z);
            const f1 = Chi(T as any, x, y, z);
            const f2 = T.xor(T.or(x, T.not(y)), z);
            const f3 = Chi(T as any, z, x, y);
            const f4 = T.xor(x, T.or(y, T.not(z)));
            return T.select(
              u32.eqz(g),
              f0,
              T.select(
                u32.eq(g, u32.const(1)),
                f1,
                T.select(u32.eq(g, u32.const(2)), f2, T.select(u32.eq(g, u32.const(3)), f3, f4))
              )
            );
          };
          const [lr] = f.doN([[...S, ...S] as any], 80, (r, cur) => {
            const [al, bl, cl, dl, el, ar, br, cr, dr, er] = cur;
            const grp = u32.shr(r, 4);
            const rGrp = u32.sub(u32.const(4), grp);
            const kl = (T as any).splat(f.memory.constants.kl[grp].get());
            const kr = (T as any).splat(f.memory.constants.kr[grp].get());
            const wl = msgBuf[f.memory.constants.idxL[r].get()].get();
            const wr = msgBuf[f.memory.constants.idxR[r].get()].get();
            const sl = u32.castTo('i32', f.memory.constants.shL[r].get());
            const sr = u32.castTo('i32', f.memory.constants.shR[r].get());
            const tl = T.add(
              T.rotl(T.add(T.add(T.add(al, wl), kl), rmdF(grp, bl, cl, dl)), sl),
              el
            );
            const tr = T.add(
              T.rotl(T.add(T.add(T.add(ar, wr), kr), rmdF(rGrp, br, cr, dr)), sr),
              er
            );
            return [[el, tl, bl, T.rotl(cl, 10), dl, er, tr, br, T.rotl(cr, 10), dr]];
          });
          const zeroW = T.const(0);
          f.doN([], 16, (k) => {
            msgBuf[k].set(zeroW);
            return [];
          });
          const [al, bl, cl, dl, el, ar, br, cr, dr, er] = lr;
          return [
            cnt,
            [
              T.add(prev[1], cl, dr),
              T.add(prev[2], dl, er),
              T.add(prev[3], el, ar),
              T.add(prev[4], al, br),
              T.add(prev[0], bl, cr),
            ],
          ];
        });
        counter.set(cnt);
        state.set(S);
      }
    )
    .fn('digestShort', ['u32', 'u32', 'u32', 'u32'], 'void', (f, len) => {
      if (!f.flags.native64bit) return;
      const { u32 } = f.types;
      const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const buf0 = f.memory.buffer[0];
      buf0
        .as8()
        .range(len, u32.sub(u32.const(64), len))
        .zero();
      buf0.as8()[len].set(u32.const(0x80));
      buf0[14].set(T.fromN('u32', u32.shl(len, 3)));
      const st0 = f.memory.state[0].state;
      st0.set(Array.from(constants.RIPEMD160_IV, (v) => T.const(v as any)) as any);
      f.functions._ripemdBlock.call(u32.const(0), u32.const(0), u32.const(1));
      const out = st0.get();
      for (let i = 0; i < 5; i++) buf0[i].set(out[i]);
      st0.as8().zero();
    })
    .use(digestFn());
  return mod;
}

export function genMd5<T extends UnsignedType>(type: T, opts?: { chunks?: number }) {
  const bufChunks = opts?.chunks ?? CHUNKS;
  const rounds = 64;
  const counterLen = 8;
  const memType = toGeneric<UnsignedType, T>(type);
  const md5Block = <G = unknown>(
    T: GetOps<UnsignedType, G> & OpsFnForType<UnsignedType, Val<UnsignedType, G>, Shift, any>,
    S: Val<UnsignedType, G>[],
    W: Val<UnsignedType, G>[]
  ): Val<UnsignedType, G>[] => {
    const prev = S;
    let [A, B, C, D] = S;
    for (let i = 0; i < rounds; i++) {
      let F, g, s;
      if (i < 16) {
        F = Chi(T, B, C, D);
        g = i;
        s = [7, 12, 17, 22];
      } else if (i < 32) {
        F = Chi(T, D, B, C);
        g = (5 * i + 1) % 16;
        s = [5, 9, 14, 20];
      } else if (i < 48) {
        F = T.xor(B, C, D);
        g = (3 * i + 5) % 16;
        s = [4, 11, 16, 23];
      } else {
        F = T.xor(C, T.or(B, T.not(D)));
        g = (7 * i) % 16;
        s = [6, 10, 15, 21];
      }
      F = T.add(T.add(T.add(A, T.const(constants.MD5_K[i])), W[g]), F);
      A = D;
      D = C;
      C = B;
      B = T.add(B, T.rotl(F, s[i % 4]));
    }
    return [A, B, C, D].map((v, idx) => T.add(v, prev[idx]));
  };
  const mod = new Module('md5')
    .mem('constants', array('u32', {}, 64))
    .batchMem('state', struct({ counter: 'u64', state: array(memType, {}, 4) }))
    .mem('buffer', array(memType, {}, bufChunks, 16))
    .use(padCounter(type, counterLen, 16, 4, true))
    .fn('_initMd5K', [], 'void', (f) => {
      if (!f.flags.nativeSIMD) return;
      const { u32 } = f.types;
      const k0 = f.flags.threads
        ? (f.memory.constants[0] as any).atomics.load()
        : f.memory.constants[0].get();
      f.ifElse(u32.eqz(k0), [], () => {
        for (let i = 63; i >= 1; i--) f.memory.constants[i].set(u32.const(constants.MD5_K[i]));
        const first = u32.const(constants.MD5_K[0]);
        if (f.flags.threads) (f.memory.constants[0] as any).atomics.store(first);
        else f.memory.constants[0].set(first);
      });
    })
    .fn('_md5Block', ['u32', 'u32', 'u32'], 'void', (f, stateIdx, bufIdx, blocks) => {
      if (!f.flags.native64bit) return;
      const { u32 } = f.types;
      const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const st = f.memory.state[stateIdx].state;
      const [S] = f.doN1([st.get()], blocks, (i, S) => {
        const W = readMSG(f, f.memory.buffer[u32.add(bufIdx, i)]);
        return [md5Block(T as any, S as any, W as any) as any];
      });
      st.set(S);
    })
    .fn(
      'reset',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, maxWritten, blockLen, maxBlocks) => {
        f.memory.state.range(batchPos, batchLen).as8().zero();
        f.functions.resetBuffer.call(batchPos, batchLen, maxWritten, blockLen, maxBlocks);
      }
    )
    .batchFn(
      'processBlocks',
      { lanes: getLanes(type), perThread: HASH_PER_THREAD, split: true },
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      (f, lanes, batchPos, perBatch, maxBlocks, blockLen, _isLast, _left, _padBlocks, bufOff) => {
        const blocks = perBatch;
        const { u32 } = f.types;
        const u64 = f.getType('u64', lanes);
        const { state, counter } = f.memory.state.lanes(lanes)[batchPos];
        const blockLen64 = u64.fromN('u32', blockLen);
        let cnt = counter.get();
        if (lanes === 1 && f.flags.native64bit) {
          f.functions._md5Block.call(
            batchPos,
            u32.add(u32.mul(batchPos, maxBlocks), bufOff),
            blocks
          );
          counter.set(u64.add(cnt, u64.mul(u64.fromN('u32', blocks), blockLen64)));
          return;
        }
        const T = f.getTypeGeneric<UnsignedType, T>(type, lanes);
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 16).lanes(lanes)[batchPos];
        if (lanes > 1) f.functions._initMd5K.call();
        let S = state.get();
        [cnt, S] = f.doN1([cnt, S], blocks, (chunkPos, cnt, S) => {
          const bIdx = u32.add(bufOff, chunkPos);
          cnt = u64.add(cnt, blockLen64);
          if (lanes === 1) {
            const W = readMSG(f, buffer[bIdx]);
            return [cnt, md5Block(T as any, S as any, W as any) as any];
          }
          // Compact 4-round rolled SIMD loop (4 groups x 4 iters = 64 rounds).
          const msgBuf = buffer[bIdx];
          const prev = [...S];
          const md5Group = (
            curS: any[],
            base: number,
            shifts4: readonly [number, number, number, number],
            mul: number,
            add: number,
            fnF: (b: any, c: any, d: any) => any
          ) => {
            const [outS] = f.doN([curS], 4, (it, s) => {
              let [A, B, C, D] = s;
              const rBase = u32.add(u32.const(base), u32.shl(it, 2));
              for (let j = 0; j < 4; j++) {
                const r = j === 0 ? rBase : u32.add(rBase, u32.const(j));
                const g = u32.and(
                  u32.add(u32.mul(r, u32.const(mul)), u32.const(add)),
                  u32.const(15)
                );
                const kv = (T as any).splat(f.memory.constants[r].get());
                const F = T.add(T.add(T.add(A, kv), msgBuf[g].get()), fnF(B, C, D));
                A = D;
                D = C;
                C = B;
                B = T.add(B, T.rotl(F, shifts4[j]));
              }
              return [[A, B, C, D]];
            });
            return outS;
          };
          let cur: any[] = [...S];
          cur = md5Group(cur, 0, [7, 12, 17, 22], 1, 0, (b, c, d) => Chi(T as any, b, c, d));
          cur = md5Group(cur, 16, [5, 9, 14, 20], 5, 1, (b, c, d) => Chi(T as any, d, b, c));
          cur = md5Group(cur, 32, [4, 11, 16, 23], 3, 5, (b, c, d) => T.xor(b, c, d));
          cur = md5Group(cur, 48, [6, 10, 15, 21], 7, 0, (b, c, d) => T.xor(c, T.or(b, T.not(d))));
          const zeroW = T.const(0);
          f.doN([], 16, (k) => {
            msgBuf[k].set(zeroW);
            return [];
          });
          return [cnt, cur.map((v: any, idx: number) => T.add(v, prev[idx]))];
        });
        counter.set(cnt);
        state.set(S);
      }
    )
    .fn('digestShort', ['u32', 'u32', 'u32', 'u32'], 'void', (f, len) => {
      if (!f.flags.native64bit) return;
      const { u32 } = f.types;
      const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const buf0 = f.memory.buffer[0];
      buf0
        .as8()
        .range(len, u32.sub(u32.const(64), len))
        .zero();
      buf0.as8()[len].set(u32.const(0x80));
      buf0[14].set(T.fromN('u32', u32.shl(len, 3)));
      const st0 = f.memory.state[0].state;
      st0.set(Array.from(constants.MD5_IV, (v) => T.const(v as any)) as any);
      f.functions._md5Block.call(u32.const(0), u32.const(0), u32.const(1));
      const out = st0.get();
      for (let i = 0; i < 4; i++) buf0[i].set(out[i]);
      st0.as8().zero();
    })
    .use(digestFn());
  return mod;
}

function blakeFn<N extends UnsignedType, G = unknown>(
  T: GetOps<N, G> & OpsFnForType<UnsignedType, Val<N, G>, Shift, Val<MaskType<N>, G>>,
  rounds: number,
  shifts: number[],
  sigma: Uint8Array,
  V: Val<N, G>[],
  MSG: Val<N, G>[]
) {
  const word = (idx: number) => MSG[sigma[idx]];
  // 4-way stage-interleaved G executes all 4 independent columns (or diagonals) step-by-step for ILP.
  const G4 = (cols: readonly [number, number, number, number][], j: number) => {
    const a = cols.map(([ai]) => V[ai]);
    const b = cols.map(([, bi]) => V[bi]);
    const c = cols.map(([, , ci]) => V[ci]);
    const d = cols.map(([, , , di]) => V[di]);
    for (let k = 0; k < 4; k++) a[k] = T.add(T.add(a[k], b[k]), word(j + k * 2));
    for (let k = 0; k < 4; k++) d[k] = T.rotr(T.xor(d[k], a[k]), shifts[0]);
    for (let k = 0; k < 4; k++) c[k] = T.add(c[k], d[k]);
    for (let k = 0; k < 4; k++) b[k] = T.rotr(T.xor(b[k], c[k]), shifts[1]);
    for (let k = 0; k < 4; k++) a[k] = T.add(T.add(a[k], b[k]), word(j + k * 2 + 1));
    for (let k = 0; k < 4; k++) d[k] = T.rotr(T.xor(d[k], a[k]), shifts[2]);
    for (let k = 0; k < 4; k++) c[k] = T.add(c[k], d[k]);
    for (let k = 0; k < 4; k++) b[k] = T.rotr(T.xor(b[k], c[k]), shifts[3]);
    for (let k = 0; k < 4; k++) {
      const [ai, bi, ci, di] = cols[k];
      V[ai] = a[k];
      V[bi] = b[k];
      V[ci] = c[k];
      V[di] = d[k];
    }
  };
  const COLS: readonly [number, number, number, number][] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
  ];
  const DIAGS: readonly [number, number, number, number][] = [
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
  ];
  for (let i = 0, j = 0; i < rounds; i++, j += 16) {
    G4(COLS, j);
    G4(DIAGS, j + 8);
  }
  return V;
}

const B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8] as const;

// Rolled 1-round BLAKE2 helper reading MSG[sigma[r][k]] directly from buffer memory (for compact SIMD/scalar loops).
function blakeRolledRound<N extends UnsignedType, G = unknown>(
  f: Pick<Scope, 'types'>,
  T: GetOps<N, G> & OpsFnForType<UnsignedType, Val<N, G>, Shift, Val<MaskType<N>, G>>,
  shifts: number[],
  V: Val<N, G>[],
  rowBase: Val<'u32'>,
  sigmaMem: any,
  msgMem: any
) {
  const { u32 } = f.types;
  const loadWord = (off: number) => {
    const idx = off === 0 ? rowBase : u32.add(rowBase, u32.const(off));
    const s = sigmaMem[idx].get();
    return msgMem[s].get();
  };
  const G4 = (cols: readonly [number, number, number, number][], j: number) => {
    const a = cols.map(([ai]) => V[ai]);
    const b = cols.map(([, bi]) => V[bi]);
    const c = cols.map(([, , ci]) => V[ci]);
    const d = cols.map(([, , , di]) => V[di]);
    for (let k = 0; k < 4; k++) a[k] = T.add(T.add(a[k], b[k]), loadWord(j + k * 2));
    for (let k = 0; k < 4; k++) d[k] = T.rotr(T.xor(d[k], a[k]), shifts[0]);
    for (let k = 0; k < 4; k++) c[k] = T.add(c[k], d[k]);
    for (let k = 0; k < 4; k++) b[k] = T.rotr(T.xor(b[k], c[k]), shifts[1]);
    for (let k = 0; k < 4; k++) a[k] = T.add(T.add(a[k], b[k]), loadWord(j + k * 2 + 1));
    for (let k = 0; k < 4; k++) d[k] = T.rotr(T.xor(d[k], a[k]), shifts[2]);
    for (let k = 0; k < 4; k++) c[k] = T.add(c[k], d[k]);
    for (let k = 0; k < 4; k++) b[k] = T.rotr(T.xor(b[k], c[k]), shifts[3]);
    for (let k = 0; k < 4; k++) {
      const [ai, bi, ci, di] = cols[k];
      V[ai] = a[k];
      V[bi] = b[k];
      V[ci] = c[k];
      V[di] = d[k];
    }
  };
  const COLS: readonly [number, number, number, number][] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
  ];
  const DIAGS: readonly [number, number, number, number][] = [
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
  ];
  G4(COLS, 0);
  G4(DIAGS, 8);
  return V;
}

export function genBlake2<T extends UnsignedType>(
  type: T,
  opts: { rounds: number; shifts: number[]; IV: any; chunks?: number }
) {
  const { rounds, shifts, IV, chunks: bufChunks = CHUNKS } = opts;
  const S = constants.BSIGMA;
  const memType = toGeneric<UnsignedType, T>(type);
  const mod = new Module('blake2')
    .mem('constants', array('u32', {}, 160))
    .batchMem(
      'init',
      struct({ salt: array(memType, {}, 2), personalization: array(memType, {}, 2) })
    )
    .batchMem('state', struct({ counter: 'u64', state: array(memType, {}, 8) }))
    .mem('buffer', array(memType, {}, bufChunks, 16))
    .fn('_initB2Sigma', [], 'void', (f) => {
      if (!f.flags.nativeSIMD) return;
      const { u32 } = f.types;
      const s1 = f.flags.threads
        ? (f.memory.constants[1] as any).atomics.load()
        : f.memory.constants[1].get();
      f.ifElse(u32.eqz(s1), [], () => {
        for (let i = 0; i < 160; i++) {
          if (i !== 1) f.memory.constants[i].set(u32.const(S[i]));
        }
        if (f.flags.threads) (f.memory.constants[1] as any).atomics.store(u32.const(1));
        else f.memory.constants[1].set(u32.const(1));
      });
    })
    .fn(
      '_blake2Scalar',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, stateIdx, bufBase, N, blockLen, isLast, left, padBlocks) => {
        if (!f.flags.native64bit) return;
        const { u32, u64 } = f.types;
        const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
        const { state, counter } = f.memory.state[stateIdx];
        let V = state.get();
        let cnt = counter.get();
        [cnt, V] = f.doN1([cnt, V], N, (chunkPos, cnt, V) => {
          const chunkIsLast = u32.and(u32.eq(chunkPos, u32.sub(N, u32.const(1))), isLast);
          const curLen = u32.select(
            chunkIsLast,
            u32.select(u32.ne(padBlocks, u32.const(0)), u32.const(0), u32.sub(blockLen, left)),
            blockLen
          );
          cnt = u64.add(cnt, u64.fromN('u32', curLen));
          const prev = [...V];
          for (let i = 0; i < 8; i++) V.push(T.const(IV![i]));
          const L = T.from(u64.name, cnt);
          for (let i = 0; i < L.length; i++) V[12 + i] = T.xor(V[12 + i], L[i]);
          V[14] = T.select(chunkIsLast, T.not(V[14]), V[14]);
          V = blakeFn(
            T,
            rounds,
            shifts,
            S,
            V,
            readMSG(f, f.memory.buffer[u32.add(bufBase, chunkPos)])
          );
          for (let i = 0; i < 8; i++) V[i] = T.xor(prev[i], V[i], V[8 + i]);
          return [cnt, V.slice(0, 8)];
        });
        counter.set(cnt);
        state.set(V);
      }
    )
    .fn(
      'reset',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, maxWritten, _blockLen, maxBlocks) => {
        f.memory.init.range(batchPos, batchLen).as8().zero();
        f.memory.state.range(batchPos, batchLen).as8().zero();
        const { u32 } = f.types;
        f.doN([], batchLen, (cnt) => {
          f.memory.buffer
            .reshape(batchPos, maxBlocks, 8)
            [u32.add(batchPos, cnt)].as8()
            .range(0, maxWritten)
            .fill(0);
          return [];
        });
      }
    )
    .batchFn(
      'initBlake2',
      { lanes: getLanes(type), perThread: MIN_PER_THREAD },
      ['u32', 'u32'],
      (f, lanes, batchPos, _perBatch, dkLen, keyLen) => {
        const { u32 } = f.types;
        const { salt, personalization } = f.memory.init.lanes(lanes)[batchPos];
        const { state } = f.memory.state.lanes(lanes)[batchPos];
        const T = f.getTypeGeneric<UnsignedType, T>(type, lanes);
        // src/hashes.ts preloads state[0..7] with the family IV; initBlake2 only xors p[0]
        // and the optional salt/personalization words on top of that RFC 7693 base state.
        // 2) param word (low 32 bits): dkLen | (keyLen<<8) | (1<<16) | (1<<24)
        let p = u32.or(dkLen, u32.shl(keyLen, 8));
        p = u32.or(p, u32.shl(u32.const(1), 16));
        p = u32.or(p, u32.shl(u32.const(1), 24));
        state[0].mut.xor(T.fromN('u32', p)); // xor into h0
        // 3) xor salt / personalization (assumed present)
        for (let i = 0; i < 2; i++) {
          state[4 + i].mut.xor(salt[i].get());
          state[6 + i].mut.xor(personalization[i].get());
        }
      }
    )
    .batchFn(
      'processOutBlocks',
      { lanes: getLanes(type), perThread: MIN_PER_THREAD },
      ['u32', 'u32', 'u32'],
      (f, lanes, batchPos, _perBatch, maxBlocks, _outBlockLen, _isLast) => {
        const { state } = f.memory.state.lanes(lanes)[batchPos];
        const S = state.get();
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, S.length).lanes(lanes)[
          batchPos
        ];
        buffer[0].set(S);
      }
    )
    .fn(
      'padding',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, batchPos, take, maxBlocks, left, blockLen, _suffix) => {
        const { u32 } = f.types;
        const isEmpty = u32.eqz(take);
        f.memory.buffer
          .reshape(batchPos, maxBlocks, 16)
          [batchPos].as8()
          .range(take, blockLen)
          .fill(0, u32.select(isEmpty, blockLen, left));
        // We padding only if message is empty. Take=0 will never happen otherwise
        return u32.select(isEmpty, u32.const(1), u32.const(0));
      }
    )
    .batchFn(
      'processBlocks',
      {
        lanes: getLanes(type),
        perThread: HASH_PER_THREAD,
        simdPrefer: type !== 'u64',
        split: true,
      },
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      (f, lanes, batchPos, perBatch, maxBlocks, blockLen, isLast, left, padBlocks, bufOff) => {
        const N = perBatch;
        const { u32 } = f.types;
        // Share ONE scalar _blake2Scalar between processBlocks(1) and digestShort on WASM.
        if (lanes === 1 && f.flags.native64bit) {
          f.functions._blake2Scalar.call(
            batchPos,
            u32.add(u32.mul(batchPos, maxBlocks), bufOff),
            N,
            blockLen,
            isLast,
            left,
            padBlocks
          );
          return;
        }
        const u64 = f.getType('u64', lanes);
        const T = f.getTypeGeneric<UnsignedType, T>(type, lanes);
        const { state, counter } = f.memory.state.lanes(lanes)[batchPos];
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 16).lanes(lanes)[batchPos];
        if (lanes > 1) f.functions._initB2Sigma.call();
        let V = state.get();
        let cnt = counter.get();
        [cnt, V] = f.doN1([cnt, V], N, (chunkPos, cnt, V) => {
          const chunkIsLast = u32.and(u32.eq(chunkPos, u32.sub(N, u32.const(1))), isLast);
          const curLen = u32.select(
            chunkIsLast,
            u32.select(u32.ne(padBlocks, u32.const(0)), u32.const(0), u32.sub(blockLen, left)),
            blockLen
          );
          cnt = u64.add(cnt, u64.fromN('u32', curLen));
          const prev = [...V];
          for (let i = 0; i < 8; i++) V.push(T.const(IV![i]));
          const L = T.from(u64.name, cnt);
          for (let i = 0; i < L.length; i++) V[12 + i] = T.xor(V[12 + i], L[i]);
          V[14] = T.select(chunkIsLast, T.not(V[14]), V[14]);
          const bIdx = u32.add(bufOff, chunkPos);
          if (lanes > 1) {
            const msgBuf = buffer[bIdx];
            [V] = f.doN([V], rounds, (r, curV) => {
              const rMod = u32.select(u32.ge(r, u32.const(10)), u32.sub(r, u32.const(10)), r);
              return [
                blakeRolledRound(
                  f,
                  T as any,
                  shifts,
                  [...curV],
                  u32.shl(rMod, 4),
                  f.memory.constants,
                  msgBuf
                ),
              ];
            });
            const zeroW = T.const(0);
            f.doN([], 16, (k) => {
              msgBuf[k].set(zeroW);
              return [];
            });
          } else {
            V = blakeFn(T, rounds, shifts, S, V, readMSG(f, buffer[bIdx]));
          }
          for (let i = 0; i < 8; i++) V[i] = T.xor(prev[i], V[i], V[8 + i]);
          return [cnt, V.slice(0, 8)];
        });
        counter.set(cnt);
        state.set(V);
      }
    )
    .fn('digestShort', ['u32', 'u32', 'u32', 'u32'], 'void', (f, len) => {
      if (!f.flags.native64bit) return;
      const { u32, u64 } = f.types;
      const is32 = type.startsWith('u32');
      const blkBytes = is32 ? 64 : 128;
      const T = f.getTypeGeneric<UnsignedType, T>(type, 1);
      const buf0 = f.memory.buffer[0];
      buf0
        .as8()
        .range(len, u32.sub(u32.const(blkBytes), len))
        .zero();
      const ivConsts = Array.from(IV, (v: any) => T.const(v));
      const param0 = is32 ? 0x01010020 : BigInt(0x01010040);
      const prev = [
        T.const(
          (is32
            ? (IV[0] ^ (param0 as number)) >>> 0
            : (IV[0] as bigint) ^ (param0 as bigint)) as any
        ),
        ...ivConsts.slice(1),
      ];
      const st0 = f.memory.state[0];
      st0.counter.set(u64.const(0));
      st0.state.set(prev as any);
      const z0 = u32.const(0);
      const one = u32.const(1);
      f.functions._blake2Scalar.call(
        z0,
        z0,
        one,
        u32.const(blkBytes),
        one,
        u32.sub(u32.const(blkBytes), len),
        z0
      );
      const out = st0.state.get();
      for (let i = 0; i < 8; i++) buf0[i].set(out[i]);
      st0.as8().zero();
    })
    .use(digestFn());
  return mod;
}

export function genBlake3(_type: TypeName, opts: { chunks?: number } = {}) {
  const bufChunks = opts.chunks ?? CHUNKS;
  if (bufChunks % 16 !== 0 || bufChunks < 16)
    throw new RangeError(`blake3 chunks must be a positive multiple of 16, got ${bufChunks}`);
  // Blake3 is actually 3 hashes:
  // - block hash: we have generic hash for up to 1kb blocks which just processes them
  //     - basically faster blake2s
  // - tree hash: we have some tree like hash that merges two children (output of block hash)
  // - output hash: different hash, which produces output
  //     - it hashes (last block from block hash) OR tree root - NOT result!
  const rounds = 7;
  const shifts = [16, 12, 8, 7];
  const blockLen = 64;
  const sigma = constants.B3_SIGMA;
  const IV = constants.B3_IV;
  const type = 'u32' as const;
  const tailSeqBlocks = MIN_PER_THREAD * getLanes(type);
  const blake3Rolled = <G = unknown>(
    f: Pick<Scope, 'doN'>,
    T: GetOps<'u32', G> & OpsFnForType<UnsignedType, Val<'u32', G>, Shift, any>,
    V0: Val<'u32', G>[],
    M0: Val<'u32', G>[]
  ): Val<'u32', G>[] => {
    const [outV] = f.doN([V0, M0], rounds, (_r, curV, curM) => {
      const nextV = blakeFn(T as any, 1, shifts, constants.B3_SIGMA, [...curV], curM);
      const nextM = B3_PERM.map((idx) => curM[idx]);
      return [nextV, nextM];
    });
    return outV;
  };
  const u32x32 = Array(32).fill('u32') as readonly 'u32'[];
  const u32x16 = Array(16).fill('u32') as readonly 'u32'[];
  // NOTE: x10 (100MB) doesn't improve performance of 100MB benchmark.
  const mod = new Module('blake3')
    .batchMem(
      'state',
      struct({
        chunksDone: 'u64',
        chunkOut: 'u64',
        //
        flags: 'u32',
        chunkPos: 'u32',
        stackPos: 'u32',
        lastBlockRem: 'u32',
        iv: array('u32', {}, 8), // personalized iv, can be different from B3_IV
        state: array('u32', {}, 8),
        // max stack for u64 is actually 55, but we're extra-cautious
        stack: array('u32', {}, 64, 8),
      })
    )
    .mem('buffer', array('u32', {}, bufChunks / 16, 16, 16)) // 16 * 16 * 4 = 1024 (1kb)
    // If everything is parallel and there is 1 block per parallel message,
    // each block produces 1 stack entry.
    .mem('stackBuffer', array('u32', {}, bufChunks, 8)) // up to 16 stack elm per 1kb of buffer
    // Shared scalar 7-round BLAKE3 permutation used by compress, compressParents, digestShort, and scalar tails.
    .fn('_b3Perm', u32x32, u32x16, (f, ...args) => {
      const { u32: T } = f.types;
      return blake3Rolled(f, T as any, args.slice(0, 16), args.slice(16, 32)) as any;
    })
    .fn(
      'compress',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, pos, len, counter, high, base, out) => {
        // Default chunk/parent compression, with the CV in locals and only eight output words.
        const { u32: T } = f.types;
        const iv = Array.from(IV, (v) => T.const(v));
        const blocks = T.max(T.const(1), T.shr(T.add(len, T.const(blockLen - 1)), 6));
        const { PARENT, ROOT, CHUNK_START, CHUNK_END } = constants.B3_Flags;
        const mask = T.select(T.and(base, T.const(PARENT)), T.const(0), T.const(0xffffffff));
        const [cv] = f.doN1([iv], blocks, (i, cv) => {
          const last = T.eq(i, T.sub(blocks, T.const(1)));
          const flags = T.or(
            T.and(base, T.const(~ROOT >>> 0)),
            T.select(last, T.and(base, T.const(ROOT)), T.const(0)),
            T.and(
              mask,
              T.or(
                T.select(T.eqz(i), T.const(CHUNK_START), T.const(0)),
                T.select(last, T.const(CHUNK_END), T.const(0))
              )
            )
          );
          const used = T.select(last, T.sub(len, T.shl(i, 6)), T.const(blockLen));
          const msg = f.memory.buffer.reshape(bufChunks, 16)[T.add(pos, i)].get();
          const V = f.flags.native64bit
            ? (f.functions._b3Perm.call(
                ...([...cv, ...iv.slice(0, 4), counter, high, used, flags, ...msg] as any)
              ) as Val<'u32'>[])
            : blakeFn(
                T,
                rounds,
                shifts,
                sigma,
                [...cv, ...iv.slice(0, 4), counter, high, used, flags],
                msg
              );
          return [V.slice(0, 8).map((v, j) => T.xor(v, V[8 + j]))];
        });
        f.memory.buffer.reshape(bufChunks * 2, 8)[out].set(cv);
      }
    )
    .fn('single', ['u32'], 'void', (f, len) => {
      const { u32: T } = f.types;
      const { ROOT, PARENT, CHUNK_START, CHUNK_END } = constants.B3_Flags;
      const zero = T.const(0);
      f.ifElse(
        T.eqz(len),
        [],
        () => {
          // All inputs are known here: constant folding reduces the empty hash to digest stores.
          const iv = Array.from(IV, (v) => T.const(v));
          const V = blakeFn(
            T,
            rounds,
            shifts,
            sigma,
            [...iv, ...iv.slice(0, 4), zero, zero, zero, T.const(CHUNK_START | CHUNK_END | ROOT)],
            Array(16).fill(zero)
          );
          f.memory.buffer
            .reshape(bufChunks * 2, 8)[0]
            .set(V.slice(0, 8).map((v, i) => T.xor(v, V[8 + i])));
        },
        () => {
          if (f.flags.nativeSIMD) {
            f.functions.compress.call(zero, len, zero, zero, T.const(ROOT), zero);
            return;
          }
          const count = T.max(T.const(1), T.shr(T.add(len, T.const(1023)), 10));
          const base = T.select(T.eq(count, T.const(1)), T.const(ROOT), zero);
          f.doN1([], count, (i) => {
            f.functions.compress.call(
              T.shl(i, 4),
              T.min(T.const(1024), T.sub(len, T.shl(i, 10))),
              i,
              zero,
              base,
              i
            );
            return [];
          });
          // Compact CVs into consumed input. Each layer pairs adjacent children
          // and carries its odd tail.
          f.forLoop(
            [count],
            (n) => T.gt(n, T.const(1)),
            (n) => [T.shr(T.add(n, T.const(1)), 1)],
            (n) => {
              const pairs = T.shr(n, 1);
              const flags = T.or(
                T.const(PARENT),
                T.select(T.eq(n, T.const(2)), T.const(ROOT), zero)
              );
              f.doN1([], pairs, (i) => {
                f.functions.compress.call(i, T.const(blockLen), zero, zero, flags, i);
                return [];
              });
              f.ifElse(T.and(n, T.const(1)), [], () => {
                const buffer = f.memory.buffer.reshape(bufChunks * 2, 8);
                buffer[pairs].set(buffer[T.sub(n, T.const(1))].get());
              });
              return [n];
            }
          );
        }
      );
    })
    .fn('compressParents', ['u32', 'u32', 'u32'], 'void', (f, batchPos, stackPos, stackPosOut) => {
      const { u32 } = f.types;
      const { iv, stack, flags } = f.memory.state[batchPos];
      const T = f.types[type];
      let V = iv.get();
      // take two items from stack and merge
      const MSG = [
        ...readMSG(f, stack[stackPos]),
        ...readMSG(f, stack[u32.add(stackPos, u32.const(1))]),
      ];
      for (let i = 0; i < 4; i++) V[8 + i] = T.const(IV[i]);
      V[13] = u32.const(0);
      V[12] = u32.const(0);
      V[14] = u32.const(blockLen);
      V[15] = u32.or(flags.get(), u32.const(constants.B3_Flags.PARENT));
      V = f.flags.native64bit
        ? (f.functions._b3Perm.call(...([...V, ...MSG] as any)) as Val<'u32'>[])
        : blakeFn(T, rounds, shifts, sigma, V, MSG);
      for (let i = 0; i < 8; i++) V[i] = T.xor(V[i], V[8 + i]);
      stack[stackPosOut].set(V.slice(0, 8));
    })
    .fn('compressParentsFull', ['u32', 'u32'], 'void', (f, batchPos, isLast) => {
      const { u32, u64 } = f.types;
      const { chunksDone, stackPos } = f.memory.state[batchPos];
      // Important notes:
      // - `isLast` leaves us with two elements on stack (compressOut will do last merge each time)
      // - we can't merge N new leaves, since they are tree. We can't merge [a,b,c,d] in a loop;
      //   for new leaves we have to do: [ab, cd], [abcd].
      // If not the last one, compress only when there are trailing zeros in chunk counter
      // chunks used as binary tree where current stack is path.
      // Zero means current leaf is finished and can be compressed.
      // 1 (001) - leaf not finished (just push current chunk to stack)
      // 2 (010) - leaf finished at depth=1 (merge with last elm on stack and push back)
      // 3 (011) - last leaf not finished
      // 4 (100) - leafs finished at depth=1 and depth=2
      let [_chunks, curStackPos] = f.forLoop(
        [u64.add(chunksDone.get(), u64.const(1)), stackPos.get()], // let chunks = chunksDone + 1
        (chunks, curStackPos) =>
          u32.and(
            u32.ne(curStackPos, u32.const(0)),
            u32.or(isLast, u64.eqz(u64.and(chunks, u64.const(1))))
          ), // stackPos && (isLast || !(chunks & 1))
        (chunks, curStackPos) => [u64.shr(chunks, 1), curStackPos], // chunks >>= 1
        (chunks, curStackPos) => {
          curStackPos = u32.sub(curStackPos, u32.const(1)); // stackPos--;
          // skip last merge on before root
          f.breakIf(
            u32.and(isLast, u32.eq(curStackPos, u32.const(0))),
            undefined,
            chunks,
            curStackPos
          );
          // mod.compressParents(gFlags, stackPos, stackPos);
          f.functions.compressParents.call(batchPos, curStackPos, curStackPos);
          return [chunks, curStackPos];
        }
      );
      chunksDone.mut.add(u64.const(1));
      stackPos.set(u32.add(curStackPos, u32.const(1))); // stackPos++;
    })
    .fn(
      'pushSubtree64',
      ['u32'],
      'void',
      (f, batchPos) => {
        if (!f.flags.threads) return;
        const { u32, u64 } = f.types;
        const { chunksDone, stackPos } = f.memory.state[batchPos];
        const nextChunks = u64.add(chunksDone.get(), u64.const(64));
        let [_c, curStackPos] = f.forLoop(
          [u64.shr(nextChunks, 6), stackPos.get()],
          (c, curStackPos) =>
            u32.and(u32.ne(curStackPos, u32.const(0)), u64.eqz(u64.and(c, u64.const(1)))),
          (c, curStackPos) => [u64.shr(c, 1), curStackPos],
          (c, curStackPos) => {
            curStackPos = u32.sub(curStackPos, u32.const(1));
            f.functions.compressParents.call(batchPos, curStackPos, curStackPos);
            return [c, curStackPos];
          }
        );
        chunksDone.set(nextChunks);
        stackPos.set(u32.add(curStackPos, u32.const(1)));
      },
      { export: false }
    )
    // Reduces aligned 64-chunk subtrees in stackBuffer in-place across worker threads.
    .batchFn(
      'reduceSubtrees',
      { lanes: 1, perThread: 64, export: false },
      ['u32', 'u32'],
      (f, _lanes, subtreeIdx, _perBatch, batchPos, lead) => {
        if (!f.flags.threads) return;
        const { u32 } = f.types;
        const T = f.types[type];
        const { iv, flags } = f.memory.state[batchPos];
        const pFlags = u32.or(flags.get(), u32.const(constants.B3_Flags.PARENT));
        const ivVals = iv.get();
        const base = u32.add(lead, u32.shl(subtreeIdx, 6));
        const sb = f.memory.stackBuffer;
        f.forLoop(
          [u32.const(32)],
          (pairs) => u32.ne(pairs, u32.const(0)),
          (pairs) => [u32.shr(pairs, 1)],
          (pairs) => {
            f.doN([], pairs, (i) => {
              const lIdx = u32.add(base, u32.shl(i, 1));
              const rIdx = u32.add(lIdx, u32.const(1));
              const MSG = [...readMSG(f, sb[lIdx]), ...readMSG(f, sb[rIdx])];
              let V: Val<'u32'>[] = [...ivVals];
              for (let k = 0; k < 4; k++) V[8 + k] = T.const(IV[k]);
              V[12] = u32.const(0);
              V[13] = u32.const(0);
              V[14] = u32.const(blockLen);
              V[15] = pFlags;
              V = f.flags.native64bit
                ? (f.functions._b3Perm.call(...([...V, ...MSG] as any)) as Val<'u32'>[])
                : blakeFn(T, rounds, shifts, sigma, V, MSG);
              for (let k = 0; k < 8; k++) V[k] = T.xor(V[k], V[8 + k]);
              sb[u32.add(base, i)].set(V.slice(0, 8));
              return [];
            });
            return [pairs];
          }
        );
      }
    )
    // processes single hash in parallel: only full chunks
    .batchFn(
      'proccessChunksSequential',
      { lanes: getLanes(type), perThread: HASH_PER_THREAD },
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      (
        f,
        lanes,
        batchPos,
        _perBatch,
        blockPos,
        blockLen,
        lastChunkPos,
        left,
        maxBlocks,
        parallelPos
      ) => {
        // f.print(`process sequential lanes=${lanes} batchPos`, batchPos, 'perBatch', perBatch);
        const { u32, u64 } = f.types;
        const u64T = f.getType('u64', lanes);
        const T = f.getType('u32', lanes);
        const { iv, chunksDone, flags: flagsMem } = f.memory.state[parallelPos];
        const chunksPerMsg = u32.div(maxBlocks, u32.const(16));
        const msgBlocks = f.memory.buffer.reshape(batchPos, maxBlocks, 16)[parallelPos];
        const block4 = msgBlocks.reshape(chunksPerMsg, 16, 16).lanes(lanes)[batchPos];
        let chunkCounter = u64.add(chunksDone.get(), u64.fromN('u32', batchPos));
        let flags = flagsMem.get();
        const flagsStart = u32.or(flags, u32.const(constants.B3_Flags.CHUNK_START));
        const flagsEnd = u32.or(flags, u32.const(constants.B3_Flags.CHUNK_END));
        let V = iv.get().map((i) => T.fromN(type, i));
        [V] = f.doN([V], 16, (cnt, V) => {
          const isLastBlock = u32.and(u32.eq(cnt, u32.const(16 - 1)));
          // const currFlags = b === 0 ? flagsStart : b === 15 ? flagsEnd : flags;
          const currFlags = u32.select(
            u32.eqz(cnt),
            flagsStart,
            u32.select(u32.eq(cnt, u32.const(15)), flagsEnd, flags)
          );
          // pos, currFlags, chunkCounter, blockPos
          const laneCounter = u64T.add(u64T.fromN('u64', chunkCounter), u64T.laneOffsets());
          for (let i = 0; i < 4; i++) V[8 + i] = T.const(IV[i]);
          const L = T.from(u64T.name, laneCounter);
          V[12] = L[0];
          V[13] = L[1];
          // V[14] = u32.select(chunkIsLast, u32.sub(blockLen, left), blockLen);
          // The isLastBlock + lastChunkPos mask was previously built as
          //   T.and(T.fromN('u32', isLastBlock), T.eq(vBatchPos, ...))
          // but T.fromN('u32', isLastBlock) splats the scalar 1 to [1,1,1,1] — a bit
          // value, not an all-ones lane mask. AND with T.eq's proper [-1,...] mask gave
          // [0,0,0,1], and since T.select lowers to v128.bitselect (bitwise, not
          // element-wise) only the LSB of `left` survived. That truncated V[14] to
          // blockLen - (left & 1) on the last block of the last chunk, so inputs whose
          // length falls in [4096k-63, 4096k-2] produced wrong digests.
          // Do the isLastBlock pick in scalar u32 (same across lanes), then gate by
          // the per-lane T.eq mask — matches the pattern in proccessChunksParallel below.
          const vBatchPos = T.add(T.laneOffsets(), T.fromN('u32', batchPos));
          V[14] = T.sub(
            T.fromN('u32', blockLen),
            T.select(
              T.eq(vBatchPos, T.fromN('u32', lastChunkPos)),
              T.fromN('u32', u32.select(isLastBlock, left, u32.const(0))),
              T.const(0)
            )
          );
          // flags?
          V[15] = T.fromN('u32', currFlags); // splats
          const MSG = readMSG(f, block4[u32.add(cnt, blockPos)]); // 16 x 16 x u32x4
          V =
            lanes === 1 && f.flags.native64bit
              ? (f.functions._b3Perm.call(...([...V, ...MSG] as any)) as any)
              : lanes > 1
                ? (blake3Rolled(f, T as any, V as any, MSG as any) as any)
                : blakeFn(T, rounds, shifts, sigma, V, MSG);
          for (let i = 0; i < 8; i++) V[i] = T.xor(V[i], V[8 + i]);
          return [V.slice(0, 8)];
        });
        f.memory.stackBuffer.lanes(lanes)[batchPos].set(V);
      }
    )
    // processes multiple hashes in parallel
    .batchFn(
      'proccessChunksParallel',
      { lanes: getLanes(type), perThread: 256, split: true },
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      (f, lanes, batchPos, perBatch, blockPos, maxBlocks, blockLen, isLast, left) => {
        // f.print(`process parallel lanes=${lanes} batchPos`, batchPos, 'perBatch', perBatch);
        const blocks = perBatch;
        const { u32 } = f.types;
        const T = f.getType('u32', lanes);
        const u64T = f.getType('u64', lanes);
        const { iv, chunkPos, flags, state, stack, stackPos, chunksDone } =
          f.memory.state.lanes(lanes)[batchPos];
        const curIV = iv.get();
        // buffer is: (M(0...batchPos), perBatch, blockLen)
        // NOTE: we don't know full batch size, so we use batchPos, it is not used in indexing
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 16).lanes(lanes)[batchPos];
        // NOTE: we assume chunkPos is same across messages here
        const chunkPos32 = u32.fromN(chunkPos.type, chunkPos.get());
        // TODO: fix, conversion breaks if load!
        const curChunksDone = u64T.add(chunksDone.get(), u64T.const(0));
        const flagsMiddle = flags.get();
        const flagsStart = T.const(constants.B3_Flags.CHUNK_START);
        const flagsEnd = T.const(constants.B3_Flags.CHUNK_END);
        // Total: blocks we've processed so far
        // chunkCtr: chunks we've processed so far
        // blockCtr: blocks we've processed inside of the current chunk
        const [_total, _chunkCtr, V, lastChunkPos] = f.forLoop(
          [u32.const(0), u32.const(0), state.get(), chunkPos32],
          (total, _chunkCtr, _V, _chunkPos) => u32.lt(total, blocks), // cnt <blocks
          (total, chunkCtr, V, chunkPos) => [total, chunkCtr, V, chunkPos],
          (total, chunkCtr, V, chunkPos) => {
            // do 1..16
            const blocksLeft = u32.sub(blocks, total);
            const N = u32.min(blocksLeft, u32.sub(u32.const(16), chunkPos));
            // if chunkPos==0: use iv
            V = f.ifElse(u32.eqz(chunkPos), V, (...V) => {
              return curIV.slice(0, V.length);
            });
            [total, V, chunkPos] = f.doN1(
              [total, V, chunkPos],
              N,
              (blockCtr, total, V, chunkPos) => {
                const chunkIsLast = u32.and(
                  u32.eq(blocksLeft, N),
                  u32.eq(blockCtr, u32.sub(N, u32.const(1))),
                  isLast
                );
                const chunkStatePos = chunkPos;
                // const currFlags = b === 0 ? flagsStart : b === 15 ? flagsEnd : flags;
                const leafStart = u32.eqz(chunkStatePos);
                const leafEnd = u32.or(u32.eq(chunkStatePos, u32.const(15)), chunkIsLast);
                const currFlags = T.or(
                  flagsMiddle,
                  T.select(leafStart, flagsStart, T.const(0)),
                  T.select(leafEnd, flagsEnd, T.const(0))
                );
                // TODO: what actually should we read?
                const MSG = readMSG(f, buffer[u32.add(blockPos, total)]);
                for (let i = 0; i < 4; i++) V[8 + i] = T.const(IV[i]);
                const L = T.from(u64T.name, u64T.add(curChunksDone, u64T.fromN('u32', chunkCtr)));
                V[12] = L[0];
                V[13] = L[1];
                // TODO: per lane?
                V[14] = T.fromN('u32', u32.select(chunkIsLast, u32.sub(blockLen, left), blockLen));
                V[15] = currFlags;
                V =
                  lanes === 1 && f.flags.native64bit
                    ? (f.functions._b3Perm.call(...([...V, ...MSG] as any)) as any)
                    : lanes > 1
                      ? (blake3Rolled(f, T as any, V as any, MSG as any) as any)
                      : blakeFn(T, rounds, shifts, sigma, V, MSG);
                for (let i = 0; i < 8; i++) V[i] = T.xor(V[i], V[8 + i]);
                chunkPos = u32.select(leafEnd, u32.const(0), u32.add(chunkPos, u32.const(1)));
                return [u32.add(total, u32.const(1)), V.slice(0, 8), chunkPos];
              }
            );
            // if ended at 15 -> write to stack buf
            f.ifElse(u32.eqz(chunkPos), [], () => {
              // stackBuffer[chunkCtr].set(V);
              let currStackPos = u32.fromN(T.name, stackPos.get());
              // let isLastChunk = u32.and(isLast, u32.eq(total, u32.sub(blocks, u32.const(1))));
              let isLastChunk = u32.and(isLast, u32.eq(total, blocks));
              stack[currStackPos].set(V);
              for (let i = 0; i < lanes; i++) {
                f.functions.compressParentsFull.call(u32.add(batchPos, u32.const(i)), isLastChunk);
              }
            });
            // write to stackBuf?
            return [total, u32.add(chunkCtr, u32.const(1)), V, chunkPos];
          }
        );
        chunkPos.set(T.fromN('u32', lastChunkPos));
        f.ifElse(
          u32.ne(lastChunkPos, u32.const(0)),
          [],
          () => {
            state.set(V);
          },
          () => {
            state.as8().copyFrom(iv, 32);
          }
        );
      }
    )
    .fn(
      'update',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, blocks, maxBlocks, blockLen, isLast, left, _padBlocks, bufOff) => {
        /*
        Parallel vs Sequential:
        we got M hashes over N blocks, what to use?
        - if we have leftovers (lastBlockPos): finish in parallel
        - last non full chunk (blocks % 16): finish in parallel
        - Other cases? There should be some "configurable metric M/N ratio" that used to choose?
          - any reasonable defaults?
        - parallelSize = 1: always use sequential, but we still need parallel
          for leftovers / the last non-full chunk.
        */
        const { u32 } = f.types;
        f.doN([], batchLen, (i) => {
          const state = f.memory.state[u32.add(batchPos, i)];
          // Base flags are 0/16/32/64; 1 marks an untouched default initialization.
          f.ifElse(u32.eq(state.flags.get(), u32.const(1)), [], () => {
            state.flags.set(u32.const(0));
            const iv = Array.from(IV, (v) => u32.const(v));
            state.iv.set(iv);
            state.state.set(iv);
          });
          return [];
        });
        const inBlocks = blocks;
        // Should be same for all batch elements
        const curPos = f.memory.state[batchPos].chunkPos.get();
        const curStackPos = f.memory.state[batchPos].stackPos.get();
        // Weird case: super broken optimization in blake3:
        const skipLast = u32.and(
          isLast, // last chunk
          u32.ne(blocks, u32.const(0)), // at least one block
          u32.eqz(curStackPos), // empty stack
          u32.le(u32.add(blocks, curPos), u32.const(16)) // <=16 blocks with already processed
        );
        const skipIdx = u32.add(bufOff, u32.sub(blocks, u32.const(1)));
        const tailSeq = f.flags.threads
          ? u32.and(
              u32.ge(batchLen, u32.const(2)),
              u32.le(batchLen, u32.const(16)),
              u32.ge(inBlocks, u32.const(1024))
            )
          : u32.and(
              u32.or(u32.eq(batchLen, u32.const(2)), u32.eq(batchLen, u32.const(3))),
              u32.ge(inBlocks, u32.const(tailSeqBlocks))
            );
        blocks = u32.select(skipLast, u32.sub(blocks, u32.const(1)), blocks);
        f.ifElse(
          tailSeq,
          [],
          () => {
            f.doN([], batchLen, (cnt) => {
              f.functions.update.call(
                u32.add(batchPos, cnt),
                u32.const(1),
                inBlocks,
                maxBlocks,
                blockLen,
                isLast,
                left,
                _padBlocks,
                bufOff
              );
              return [];
            });
          },
          () =>
            f.ifElse(
              u32.gt(batchLen, u32.const(1)),
              [],
              () => {
                f.brIf(0, u32.eqz(blocks));
                // Process inside single call, no sequential
                f.functions.proccessChunksParallel.call(
                  batchPos, // batchPos
                  batchLen, // batchLen
                  blocks, // ->per Batch
                  bufOff, // blockPos
                  maxBlocks,
                  blockLen,
                  u32.and(isLast, u32.eqz(skipLast)),
                  left
                );
              },
              () => {
                const STATE = f.memory.state[batchPos];
                const { stackPos, stack } = STATE;
                const prefix = u32.min(blocks, u32.sub(u32.const(16), curPos));
                const processPrefix = u32.and(
                  u32.ne(curPos, u32.const(0)),
                  u32.ne(prefix, u32.const(0))
                );
                let blocksProcessed = bufOff;
                f.ifElse(processPrefix, [], () => {
                  f.functions.proccessChunksParallel.call(
                    batchPos, // batchPos
                    batchLen, // batchLen
                    prefix, // ->per Batch
                    blocksProcessed, // blockPos?
                    maxBlocks,
                    blockLen,
                    u32.and(isLast, u32.eq(prefix, blocks), u32.eqz(skipLast)),
                    left
                  );
                });
                blocks = u32.select(processPrefix, u32.sub(blocks, prefix), blocks);
                blocksProcessed = u32.select(
                  processPrefix,
                  u32.add(blocksProcessed, prefix),
                  blocksProcessed
                );
                const blockChunks = u32.div(blocks, u32.const(16));
                // const blockChunks = ceilDiv(blocks, u32.const(16));
                const blocksLeft = u32.sub(blocks, u32.mul(blockChunks, u32.const(16)));
                [blocksProcessed] = f.ifElse(
                  u32.ne(blocks, u32.const(0)),
                  [blocksProcessed],
                  (blocksProcessed) => {
                    const lastChunkPos = u32.select(
                      u32.and(isLast, u32.eqz(blocksLeft)),
                      u32.sub(blockChunks, u32.const(1)),
                      blockChunks
                    );
                    [blocksProcessed] = f.ifElse(
                      u32.ne(blockChunks, u32.const(0)),
                      [blocksProcessed],
                      (blocksProcessed) => {
                        f.functions.proccessChunksSequential.call(
                          u32.const(0),
                          blockChunks,
                          u32.const(16),
                          blocksProcessed,
                          blockLen,
                          lastChunkPos,
                          left,
                          maxBlocks,
                          batchPos
                        );
                        return [u32.add(blocksProcessed, u32.mul(blockChunks, u32.const(16)))];
                      }
                    );
                    // at this point we have blockChunks inside stackBuf
                    const stackBuffer = f.memory.stackBuffer;
                    if (f.flags.threads) {
                      const { u64 } = f.types;
                      const rem64 = u32.and(u64.toN('u32', STATE.chunksDone.get()), u32.const(63));
                      const lead0 = u32.and(u32.sub(u32.const(64), rem64), u32.const(63));
                      const lead = u32.min(lead0, blockChunks);
                      const afterLead = u32.sub(blockChunks, lead);
                      // Reserve at least 1 final chunk when finalizing so ROOT handling stays in compressParentsFull.
                      const reserve = u32.and(
                        isLast,
                        u32.eqz(blocksLeft),
                        u32.ne(afterLead, u32.const(0))
                      );
                      const avail = u32.sub(afterLead, reserve);
                      const subtrees = u32.shr(avail, 6);
                      f.ifElse(
                        u32.ge(subtrees, u32.const(2)),
                        [],
                        () => {
                          f.doN([], lead, (i) => {
                            const curBuf = readMSG(f, stackBuffer[i]);
                            stack[stackPos.get()].set(curBuf);
                            f.functions.compressParentsFull.call(batchPos, u32.const(0));
                            return [];
                          });
                          f.functions.reduceSubtrees.call(
                            u32.const(0),
                            subtrees,
                            u32.const(64),
                            batchPos,
                            lead
                          );
                          f.doN([], subtrees, (t) => {
                            const curBuf = readMSG(f, stackBuffer[u32.add(lead, u32.shl(t, 6))]);
                            stack[stackPos.get()].set(curBuf);
                            f.functions.pushSubtree64.call(batchPos);
                            return [];
                          });
                          const tailStart = u32.add(lead, u32.shl(subtrees, 6));
                          const tailCnt = u32.sub(blockChunks, tailStart);
                          f.doN([], tailCnt, (j) => {
                            const i = u32.add(tailStart, j);
                            const curBuf = readMSG(f, stackBuffer[i]);
                            stack[stackPos.get()].set(curBuf);
                            const isLast2 = u32.and(isLast, u32.eq(i, lastChunkPos));
                            f.functions.compressParentsFull.call(batchPos, isLast2);
                            return [];
                          });
                        },
                        () => {
                          f.doN([], blockChunks, (i) => {
                            const curBuf = readMSG(f, stackBuffer[i]);
                            stack[stackPos.get()].set(curBuf);
                            const isLast2 = u32.and(isLast, u32.eq(i, lastChunkPos));
                            f.functions.compressParentsFull.call(batchPos, isLast2);
                            return [];
                          });
                        }
                      );
                    } else {
                      f.doN([], blockChunks, (i) => {
                        const curBuf = readMSG(f, stackBuffer[i]);
                        stack[stackPos.get()].set(curBuf);
                        const isLast2 = u32.and(isLast, u32.eq(i, lastChunkPos));
                        f.functions.compressParentsFull.call(batchPos, isLast2);
                        return [];
                      });
                    }
                    return [blocksProcessed];
                  }
                );
                // isLast && !stackPos && blocksLeft nonEmpty
                f.ifElse(u32.ne(blocksLeft, u32.const(0)), [], () => {
                  f.functions.proccessChunksParallel.call(
                    batchPos, // batchPos
                    batchLen, // batchLen
                    blocksLeft, // -> per Batch
                    blocksProcessed, // blockPos?
                    maxBlocks,
                    blockLen,
                    u32.and(isLast, u32.eqz(skipLast)),
                    left
                  );
                });
              }
            )
        );
        f.ifElse(u32.eqz(tailSeq), [], () => {
          f.doN([], batchLen, (cnt) => {
            const STATE = f.memory.state[u32.add(batchPos, cnt)];
            const { stack, lastBlockRem, state, iv } = STATE;
            f.ifElse(u32.eqz(STATE.chunkPos.get()), [], () => {
              state.as8().copyFrom(iv, 32);
            });
            // If there we have nothing on stack: copy last chunk as input for output function
            f.ifElse(skipLast, [], () => {
              const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 16)[
                u32.add(batchPos, cnt)
              ];
              const chunk = readMSG(f, buffer[skipIdx]);
              stack[0].set(chunk.slice(0, 8));
              stack[1].set(chunk.slice(8));
              lastBlockRem.set(u32.sub(blockLen, left));
            });
            return [];
          });
        });
      }
    )
    // Single-lane squeeze helper so batchFn(lanes: 1) doesn't duplicate SIMD squeeze code.
    .fn(
      '_squeezeOne',
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, blocks, maxBlocks, outBlockLen) => {
        const { u32: T, u64: u64T } = f.types;
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 16)[batchPos];
        const { state, flags, stack, chunkOut, stackPos, lastBlockRem, chunkPos } =
          f.memory.state[batchPos];
        const curFlags = T.or(
          flags.get(),
          T.select(
            T.eqz(stackPos.get()),
            T.or(
              T.select(T.eqz(chunkPos.get()), T.const(constants.B3_Flags.CHUNK_START), T.const(0)),
              T.const(constants.B3_Flags.CHUNK_END)
            ),
            T.const(constants.B3_Flags.PARENT)
          ),
          T.const(constants.B3_Flags.ROOT)
        );
        const MSG = [...stack[0].get(), ...stack[1].get()];
        let [curChunkOut] = f.doN1([chunkOut.get()], blocks, (cnt, curChunkOut) => {
          let V = state.get();
          const prev = [...V];
          for (let i = 0; i < 4; i++) V[8 + i] = T.const(IV[i]);
          const L = T.from(u64T.name, u64T.add(curChunkOut, u64T.const(0)));
          V[12] = L[0];
          V[13] = L[1];
          V[14] = T.select(T.eqz(stackPos.get()), lastBlockRem.get(), outBlockLen);
          V[15] = curFlags;
          V = f.flags.native64bit
            ? (f.functions._b3Perm.call(...([...V, ...MSG] as any)) as Val<'u32'>[])
            : blakeFn(T, rounds, shifts, sigma, V, MSG);
          const out = [];
          for (let i = 0; i < 8; i++) out.push(T.xor(V[i], V[8 + i]));
          for (let i = 0; i < 8; i++) out.push(T.xor(prev[i], V[8 + i]));
          buffer[cnt].set(out);
          return [u64T.add(curChunkOut, u64T.const(1))];
        });
        chunkOut.set(curChunkOut);
      }
    )
    .batchFn(
      'squeeze',
      { lanes: 1, perThread: MIN_PER_THREAD },
      ['u32', 'u32', 'u32'],
      (f, _lanes, batchPos, perBatch, maxBlocks, outBlockLen, _isLast) => {
        f.functions._squeezeOne.call(batchPos, perBatch, maxBlocks, outBlockLen);
      }
    )
    .fn(
      'padding',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      ['u32'],
      (f, batchPos, take, maxBlocks, left, blockLen, _suffix) => {
        const { u32 } = f.types;
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 16)[batchPos];
        const isEmpty = u32.eqz(take);
        f.ifElse(u32.or(isEmpty, left), [], () => {
          buffer
            .as8()
            .range(take, u32.select(isEmpty, blockLen, left))
            .zero();
        });
        return [u32.const(0)];
      }
    )
    .fn(
      'clear',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, maxWritten, _blockLen, maxBlocks) => {
        f.memory.state.range(batchPos, batchLen).as8().zero();
        const { u32 } = f.types;
        f.memory.stackBuffer
          .as8()
          .range(
            0,
            u32.select(
              batchLen,
              u32.shl(u32.shr(u32.add(maxWritten, u32.const(1023)), 10), 5),
              u32.const(0)
            )
          )
          .zero();
        f.doN([], batchLen, (cnt) => {
          f.memory.buffer
            .reshape(batchPos, maxBlocks, 16)
            [u32.add(batchPos, cnt)].as8()
            .range(0, maxWritten)
            .fill(0);
          return [];
        });
      }
    )
    .fn(
      'processBlocks',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, pos, count, blocks, max, blockLen, last, left, pad, bufOff) => {
        const T = f.types.u32,
          one = T.const(1);
        const state = f.memory.state[pos],
          len = T.sub(T.mul(blocks, blockLen), left);
        const eligible = T.and(
          T.eqz(pos),
          T.eqz(bufOff),
          T.eq(count, one),
          T.eq(state.flags.get(), one),
          last,
          f.flags.nativeSIMD ? T.le(len, T.const(1024)) : one
        );
        f.ifElse(
          eligible,
          [],
          () => {
            state.flags.set(T.add(one, T.max(T.const(64), T.mul(blocks, blockLen))));
            f.functions.single.call(len);
          },
          () => {
            f.functions.update.call(pos, count, blocks, max, blockLen, last, left, pad, bufOff);
          }
        );
      }
    )
    .fn(
      'processBlocks_start',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, pos, count, blocks, max, blockLen, last, left, pad, bufOff) => {
        const { u32 } = f.types;
        if (!f.flags.threads) {
          f.functions.processBlocks.call(
            pos,
            count,
            blocks,
            max,
            blockLen,
            last,
            left,
            pad,
            bufOff
          );
          return u32.const(0);
        }
        // Only offload multi-lane non-final parallel batches that bypass tailSeq (intra-message tree).
        const canSplit = u32.and(
          u32.or(
            u32.gt(count, u32.const(16)),
            u32.and(u32.ge(count, u32.const(4)), u32.lt(blocks, u32.const(1024)))
          ),
          u32.eqz(last),
          u32.ne(blocks, u32.const(0))
        );
        const [mask] = f.ifElse(
          canSplit,
          [u32.const(0)],
          (_m) => {
            f.doN([], count, (i) => {
              const state = f.memory.state[u32.add(pos, i)];
              f.ifElse(u32.eq(state.flags.get(), u32.const(1)), [], () => {
                state.flags.set(u32.const(0));
                const iv = Array.from(IV, (v) => u32.const(v));
                state.iv.set(iv);
                state.state.set(iv);
              });
              return [];
            });
            const [m] = (f.functions as any).proccessChunksParallel_start.call(
              pos,
              count,
              blocks,
              bufOff,
              max,
              blockLen,
              u32.const(0),
              u32.const(0)
            );
            return [m];
          },
          (_m) => {
            f.functions.processBlocks.call(
              pos,
              count,
              blocks,
              max,
              blockLen,
              last,
              left,
              pad,
              bufOff
            );
            return [u32.const(0)];
          }
        );
        return mask;
      }
    )
    .fn(
      'processOutBlocks',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, pos, count, ...args) => {
        const T = f.types.u32;
        // A completed direct call stores its padded input span plus one (at least 65).
        f.ifElse(
          T.and(T.eq(count, T.const(1)), T.gt(f.memory.state[pos].flags.get(), T.const(64))),
          [],
          () => {},
          () => {
            f.functions.squeeze.call(pos, count, ...args);
          }
        );
      }
    )
    .fn(
      'reset',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, pos, count, written, blockLen, max) => {
        const T = f.types.u32,
          one = T.const(1),
          flags = f.memory.state[pos].flags.get();
        const known = T.and(
          T.eq(count, one),
          T.and(flags, one),
          T.le(flags, T.add(one, T.mul(max, blockLen)))
        );
        f.ifElse(
          known,
          [],
          () => {
            const span = T.max(written, T.sub(flags, one));
            f.memory.buffer.reshape(pos, max, 16)[pos].as8().range(0, span).zero();
            f.memory.state[pos].flags.set(T.const(0));
          },
          () => {
            f.functions.clear.call(pos, count, written, blockLen, max);
          }
        );
      }
    )
    .fn(
      'digest',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, length, maxBlocks, blockLen, suffix, outBlocks, maxOutBlocks, outBlockLen) => {
        const T = f.types.u32;
        const zero = T.const(0);
        const one = T.const(1);
        const blocks = T.div(T.add(length, T.sub(blockLen, one)), blockLen);
        const left = T.sub(T.mul(blocks, blockLen), length);
        const [pad] = f.functions.padding.call(zero, length, maxBlocks, left, blockLen, suffix);
        f.functions.processBlocks.call(
          zero,
          one,
          T.add(blocks, pad),
          maxBlocks,
          blockLen,
          one,
          left,
          pad,
          zero
        );
        f.ifElse(T.ne(outBlocks, zero), [], () => {
          f.functions.processOutBlocks.call(zero, one, outBlocks, maxOutBlocks, outBlockLen, one);
        });
      }
    )
    .fn('digestShort', ['u32', 'u32', 'u32', 'u32'], 'void', (f, len) => {
      if (!f.flags.native64bit) return;
      const { u32: T } = f.types;
      const { CHUNK_START, CHUNK_END, ROOT } = constants.B3_Flags;
      const buf0 = f.memory.buffer.reshape(bufChunks, 16)[0];
      buf0
        .as8()
        .range(len, T.sub(T.const(64), len))
        .zero();
      const MSG = readMSG(f, buf0);
      const iv = Array.from(IV, (v) => T.const(v));
      const zero = T.const(0);
      const V = f.functions._b3Perm.call(
        ...([
          ...iv,
          ...iv.slice(0, 4),
          zero,
          zero,
          len,
          T.const(CHUNK_START | CHUNK_END | ROOT),
          ...MSG,
        ] as any)
      ) as Val<'u32'>[];
      f.memory.buffer
        .reshape(bufChunks * 2, 8)[0]
        .set(V.slice(0, 8).map((v, i) => T.xor(v, V[8 + i])));
    });
  return mod;
}

const KT_CHUNK_LEN = 8192;
const KT_CHUNK_LANES = KT_CHUNK_LEN / 8; // 1024 u64 lanes per 8 KiB chunk
const KT_ROUNDS = 12;
const KT_PAD_MSB = /* @__PURE__ */ BigInt('0x8000000000000000');
const KT_LEAF_SEP = /* @__PURE__ */ BigInt(0x0b);

export function genKT(
  _type: 'u64',
  opts: { rate: number; cvLen: number; leaves?: number; chunks?: number }
) {
  const { rate, cvLen } = opts;
  const maxLeaves =
    opts.leaves ?? (opts.chunks ? Math.max(4, Math.floor(opts.chunks / 128) * 2) : 1280);
  if (maxLeaves < 2 || maxLeaves % 2 !== 0)
    throw new RangeError(`kt leaves must be an even integer >= 2, got ${maxLeaves}`);
  if (rate % 8 !== 0 || cvLen % 8 !== 0)
    throw new RangeError(`kt rate/cvLen must be multiples of 8, got ${rate}/${cvLen}`);
  const rateLanes = rate / 8;
  const cvLanes = cvLen / 8;
  const fullBlocks = Math.floor(KT_CHUNK_LEN / rate); // 48 (KT128) or 60 (KT256)
  const remLanes = (KT_CHUNK_LEN - fullBlocks * rate) / 8; // 16 (KT128) or 4 (KT256)
  const sepLane = remLanes;
  const padLane = rateLanes - 1;
  const rcSlice = constants.SHA3_IOTA.slice(constants.SHA3_IOTA.length - KT_ROUNDS);
  const mod = new Module(`kt_${rate}`)
    .mem('rc', array('u64', {}, KT_ROUNDS))
    .batchMem(
      'state',
      struct({
        bytePos: 'u32',
        state: array('u64', {}, 25),
      })
    )
    .mem(
      'leaf',
      struct({
        bytePos: 'u32',
        state: array('u64', {}, 25),
      })
    )
    .mem('buffer', array('u64', {}, maxLeaves, KT_CHUNK_LANES)) // maxLeaves * 8 KiB (default 10 MiB)
    .mem('cvBuffer', array('u64', {}, maxLeaves, cvLanes))
    .fn('initKeccak', [], 'void', (f) => {
      const { u64 } = f.types;
      f.ifElse(u64.eqz(f.memory.rc[0].get()), [], () => {
        for (let i = 0; i < rcSlice.length; i++) f.memory.rc[i].set(u64.const(rcSlice[i]));
      });
    })
    .fn('_keccakF1', ['u32'], 'void', (f, pos) => {
      const st = f.memory.state[pos].state;
      const [out] = keccakFn(f, 'u64', st.get() as any, KT_ROUNDS, 1);
      st.set(out as any);
    })
    .fn('_keccakFLeaf', [], 'void', (f) => {
      const st = f.memory.leaf.state;
      const [out] = keccakFn(f, 'u64', st.get() as any, KT_ROUNDS, 1);
      st.set(out as any);
    })
    // Register-resident 8 KiB leaf kernel: keeps all 25 u64x2 lanes in locals across all 49/61 permutations.
    .batchFn(
      'processLeaves',
      { lanes: getLanes('u64'), perThread: 4, split: true },
      ['u32'],
      (f, lanes, batchPos, _perBatch, leafBufOff) => {
        const { u32 } = f.types;
        const T = f.getTypeGeneric<'u64', 'u64'>('u64', lanes);
        const leafIdx = u32.add(leafBufOff, batchPos);
        const leaves = f.memory.buffer.lanes(lanes)[leafIdx];
        let S: Val<any, 'u64'>[] = new Array(25).fill(T.const(_0n));
        [S] = f.doN1([S, u32.const(0)], u32.const(fullBlocks), (_b, S, off) => {
          for (let i = 0; i < rateLanes; i++) {
            S[i] = T.xor(S[i], readMSG(f, leaves[u32.add(off, u32.const(i))], false));
          }
          const [nextS] = keccakFn(f, 'u64', S, KT_ROUNDS, lanes);
          return [nextS, u32.add(off, u32.const(rateLanes))];
        });
        const remBase = fullBlocks * rateLanes;
        for (let i = 0; i < remLanes; i++) {
          S[i] = T.xor(S[i], readMSG(f, leaves[remBase + i], false));
        }
        // Single bulk memory.fill while the 8/16 KiB leaf pair is still hot in L1d.
        f.memory.buffer
          .as8()
          .range(u32.shl(leafIdx, 13), u32.const(lanes * KT_CHUNK_LEN))
          .zero();
        S[sepLane] = T.xor(S[sepLane], T.const(KT_LEAF_SEP));
        S[padLane] = T.xor(S[padLane], T.const(KT_PAD_MSB));
        [S] = keccakFn(f, 'u64', S, KT_ROUNDS, lanes);
        f.memory.cvBuffer.lanes(lanes)[leafIdx].set(S.slice(0, cvLanes));
      }
    )
    // Absorb arbitrary byte slice buffer[bufOffBytes .. bufOffBytes+len) into state[pos], wiping buffer on read.
    .fn('absorbPartial', ['u32', 'u32', 'u32'], 'void', (f, pos, bufOffBytes, len) => {
      const { u32, u64 } = f.types;
      const st = f.memory.state[pos];
      const st8 = st.state.as8();
      const buf8 = f.memory.buffer.as8();
      let bPos = st.bytePos.get();
      let off = bufOffBytes;
      let rem = len;
      // 1. Align bPos to 0 if non-zero.
      [bPos, off, rem] = f.ifElse(
        u32.and(u32.ne(bPos, u32.const(0)), u32.ne(rem, u32.const(0))),
        [bPos, off, rem],
        (bPos, off, rem) => {
          const take = u32.min(rem, u32.sub(u32.const(rate), bPos));
          f.doN([], take, (i) => {
            const bi = u32.add(off, i);
            const byte = buf8[bi].get();
            buf8[bi].set(u32.const(0));
            st8[u32.add(bPos, i)].mut.xor(byte);
            return [];
          });
          bPos = u32.add(bPos, take);
          off = u32.add(off, take);
          rem = u32.sub(rem, take);
          [bPos] = f.ifElse(u32.eq(bPos, u32.const(rate)), [bPos], (_bPos) => {
            f.functions._keccakF1.call(pos);
            return [u32.const(0)];
          });
          return [bPos, off, rem];
        }
      );
      // 2. Full rate-byte blocks in locals (bPos === 0).
      const full = u32.div(rem, u32.const(rate));
      [off, rem] = f.ifElse(u32.ne(full, u32.const(0)), [off, rem], (off, rem) => {
        let S = st.state.get();
        [S, off] = f.doN1([S, off], full, (_b, S, off) => {
          for (let i = 0; i < rateLanes; i++) {
            const p = u32.add(off, u32.const(i * 8));
            const w = buf8[p].read('u64');
            buf8[p].write('u64', u64.const(_0n));
            S[i] = u64.xor(S[i], w);
          }
          const [nextS] = keccakFn(f, 'u64', S as any, KT_ROUNDS, 1);
          return [nextS as any, u32.add(off, u32.const(rate))];
        });
        st.state.set(S);
        return [off, u32.sub(rem, u32.mul(full, u32.const(rate)))];
      });
      // 3. Remaining tail (< rate bytes).
      [bPos] = f.ifElse(u32.ne(rem, u32.const(0)), [bPos], (bPos) => {
        f.doN([], rem, (i) => {
          const bi = u32.add(off, i);
          const byte = buf8[bi].get();
          buf8[bi].set(u32.const(0));
          st8[u32.add(bPos, i)].mut.xor(byte);
          return [];
        });
        return [u32.add(bPos, rem)];
      });
      st.bytePos.set(bPos);
    })
    // Absorb cvCount CVs from cvBuffer[cvOff .. cvOff+cvCount) into state[pos] (bytePos is always 8-byte aligned).
    .fn('absorbCVs', ['u32', 'u32', 'u32'], 'void', (f, pos, cvOff, cvCount) => {
      const { u32 } = f.types;
      const st = f.memory.state[pos];
      let lanePos = u32.shr(st.bytePos.get(), 3);
      [lanePos] = f.doN([lanePos], cvCount, (c, lanePos) => {
        const cv = readMSG(f, f.memory.cvBuffer[u32.add(cvOff, c)]);
        for (let k = 0; k < cvLanes; k++) {
          st.state[lanePos].mut.xor(cv[k]);
          lanePos = u32.add(lanePos, u32.const(1));
          [lanePos] = f.ifElse(u32.eq(lanePos, u32.const(rateLanes)), [lanePos], (_lanePos) => {
            f.functions._keccakF1.call(pos);
            return [u32.const(0)];
          });
        }
        return [lanePos];
      });
      st.bytePos.set(u32.shl(lanePos, 3));
    })
    .fn('finalizeSponge', ['u32', 'u32'], 'void', (f, pos, suffix) => {
      const { u32 } = f.types;
      const st = f.memory.state[pos];
      const st8 = st.state.as8();
      st8[st.bytePos.get()].mut.xor(suffix);
      st8[rate - 1].mut.xor(u32.const(0x80));
      f.functions._keccakF1.call(pos);
      st.bytePos.set(u32.const(0));
    })
    // Absorb arbitrary byte slice buffer[bufOffBytes .. bufOffBytes+len) into leaf state, wiping buffer on read.
    .fn('absorbLeaf', ['u32', 'u32'], 'void', (f, bufOffBytes, len) => {
      const { u32, u64 } = f.types;
      const st = f.memory.leaf;
      const st8 = st.state.as8();
      const buf8 = f.memory.buffer.as8();
      let bPos = st.bytePos.get();
      let off = bufOffBytes;
      let rem = len;
      [bPos, off, rem] = f.ifElse(
        u32.and(u32.ne(bPos, u32.const(0)), u32.ne(rem, u32.const(0))),
        [bPos, off, rem],
        (bPos, off, rem) => {
          const take = u32.min(rem, u32.sub(u32.const(rate), bPos));
          f.doN([], take, (i) => {
            const bi = u32.add(off, i);
            const byte = buf8[bi].get();
            buf8[bi].set(u32.const(0));
            st8[u32.add(bPos, i)].mut.xor(byte);
            return [];
          });
          bPos = u32.add(bPos, take);
          off = u32.add(off, take);
          rem = u32.sub(rem, take);
          [bPos] = f.ifElse(u32.eq(bPos, u32.const(rate)), [bPos], (_bPos) => {
            f.functions._keccakFLeaf.call();
            return [u32.const(0)];
          });
          return [bPos, off, rem];
        }
      );
      const full = u32.div(rem, u32.const(rate));
      [off, rem] = f.ifElse(u32.ne(full, u32.const(0)), [off, rem], (off, rem) => {
        let S = st.state.get();
        [S, off] = f.doN1([S, off], full, (_b, S, off) => {
          for (let i = 0; i < rateLanes; i++) {
            const p = u32.add(off, u32.const(i * 8));
            const w = buf8[p].read('u64');
            buf8[p].write('u64', u64.const(_0n));
            S[i] = u64.xor(S[i], w);
          }
          const [nextS] = keccakFn(f, 'u64', S as any, KT_ROUNDS, 1);
          return [nextS as any, u32.add(off, u32.const(rate))];
        });
        st.state.set(S);
        return [off, u32.sub(rem, u32.mul(full, u32.const(rate)))];
      });
      [bPos] = f.ifElse(u32.ne(rem, u32.const(0)), [bPos], (bPos) => {
        f.doN([], rem, (i) => {
          const bi = u32.add(off, i);
          const byte = buf8[bi].get();
          buf8[bi].set(u32.const(0));
          st8[u32.add(bPos, i)].mut.xor(byte);
          return [];
        });
        return [u32.add(bPos, rem)];
      });
      st.bytePos.set(bPos);
    })
    // Finalize the partial leaf state, absorb its CV directly into state[finalPos], and wipe leaf state.
    .fn('flushLeaf', ['u32'], 'void', (f, finalPos) => {
      const { u32 } = f.types;
      const leafSt = f.memory.leaf;
      const st8 = leafSt.state.as8();
      st8[leafSt.bytePos.get()].mut.xor(u32.const(0x0b));
      st8[rate - 1].mut.xor(u32.const(0x80));
      f.functions._keccakFLeaf.call();
      const cv = leafSt.state.get().slice(0, cvLanes);
      leafSt.as8().zero();
      const st = f.memory.state[finalPos];
      let lanePos = u32.shr(st.bytePos.get(), 3);
      for (let k = 0; k < cvLanes; k++) {
        st.state[lanePos].mut.xor(cv[k]);
        lanePos = u32.add(lanePos, u32.const(1));
        [lanePos] = f.ifElse(u32.eq(lanePos, u32.const(rateLanes)), [lanePos], (_lp) => {
          f.functions._keccakF1.call(finalPos);
          return [u32.const(0)];
        });
      }
      st.bytePos.set(u32.shl(lanePos, 3));
    })
    // Squeeze `blocks` rate-byte blocks from state[pos] into buffer starting at u64 index `bufOffU64`.
    .fn(
      'squeezeBlocks',
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, pos, bufOffU64, blocks, isLast) => {
        const { u32 } = f.types;
        const st = f.memory.state[pos].state;
        const buf64 = f.memory.buffer.reshape(maxLeaves * KT_CHUNK_LANES);
        f.doN1([bufOffU64], blocks, (cnt, base) => {
          const S = st.get();
          for (let i = 0; i < rateLanes; i++) buf64[u32.add(base, u32.const(i))].set(S[i]);
          const more = u32.lt(u32.add(cnt, u32.const(1)), blocks);
          f.ifElse(u32.or(u32.eqz(isLast), more), [], () => {
            f.functions._keccakF1.call(pos);
          });
          return [u32.add(base, u32.const(rateLanes))];
        });
      }
    )
    // Parallel SingleNode (|S| <= 8192) hashing across many equal-length messages (u64x2 SIMD + threads).
    .batchFn(
      'processParallelSmall',
      { lanes: getLanes('u64'), perThread: 64 },
      ['u32'],
      (f, lanes, batchPos, perBatch, strideBlocks) => {
        const T = f.getTypeGeneric<'u64', 'u64'>('u64', lanes);
        const buf = f.memory.buffer.reshape(batchPos, strideBlocks, rateLanes).lanes(lanes)[
          batchPos
        ];
        let S: Val<any, 'u64'>[] = new Array(25).fill(T.const(_0n));
        [S] = f.doN1([S], perBatch, (b, S) => {
          for (let i = 0; i < rateLanes; i++) {
            S[i] = T.xor(S[i], readMSG(f, buf[b][i]));
          }
          return keccakFn(f, 'u64', S, KT_ROUNDS, lanes);
        });
        f.memory.state.lanes(lanes)[batchPos].state.set(S);
      }
    )
    // Single-block fast path for opts === undefined and msg.length <= rate - 2 (166 B for KT128, 134 B for KT256).
    .fn('digestShort', ['u32'], 'void', (f, len) => {
      if (!f.flags.native64bit) return;
      const { u32 } = f.types;
      const T = f.getTypeGeneric<'u64', 'u64'>('u64', 1);
      f.functions.initKeccak.call();
      const buf8 = f.memory.buffer.as8();
      buf8.range(len, u32.sub(u32.const(rate), len)).zero();
      // S = M || right_encode(0) = M || 0x00, followed by SingleNode suffix 0x07 and pad10*1 MSB 0x80.
      buf8[u32.add(len, u32.const(1))].mut.xor(u32.const(0x07));
      buf8[rate - 1].mut.xor(u32.const(0x80));
      let S: Val<any, 'u64'>[] = new Array(25).fill(T.const(_0n));
      const buf64 = f.memory.buffer.reshape(maxLeaves * KT_CHUNK_LANES);
      for (let i = 0; i < rateLanes; i++) S[i] = readMSG(f, buf64[i]);
      [S] = keccakFn(f, 'u64', S, KT_ROUNDS, 1);
      for (let i = 0; i < cvLanes; i++) buf64[i].set(S[i]);
    })
    .fn(
      'reset',
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, maxWrittenBytes, clearCvs) => {
        const { u32 } = f.types;
        f.memory.state.range(batchPos, batchLen).as8().zero();
        f.memory.leaf.as8().zero();
        f.ifElse(u32.ne(maxWrittenBytes, u32.const(0)), [], () => {
          f.memory.buffer.as8().range(0, maxWrittenBytes).zero();
        });
        f.ifElse(u32.ne(clearCvs, u32.const(0)), [], () => {
          f.memory.cvBuffer.range(0, clearCvs).as8().zero();
        });
      }
    );
  return mod;
}
