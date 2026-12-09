/**
 * Core AES logic.
 * The file is not used in end-user code. Instead, it's used by awasm-compiler
 * to generate different build targets (wasm, wasm_threads, js, runtime).
 * @module
 */
import type {
  ArraySpec,
  FnDef,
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
import {
  ghashOutVec,
  ghashParallelOps,
  ghashResetTable,
  ghashState,
  ghashTableSpec,
  poly1305Ops,
  polyInitWords,
  polyStateSpec,
} from './mac.ts';
import { CHUNKS, getLanes, MIN_PER_THREAD, readMSG } from './utils.ts';

// `doN`/`doN1` state accepts arrays/objects; keep this minimal and compatible with any `Val<...>`.
type Shape = symbol | Shape[] | { [k: string]: Shape };

// Salsa / ChaCha
// --------------

// Shared Salsa/ChaCha stream block width: ChaCha20 serializes one 16-word state into 64 bytes,
// and the local Salsa-compatible path keeps the same 512-bit block size for tail/MAC math.
const BLOCK_LEN = 64;
// Shared Poly1305/AEAD MAC granularity:
// RFC 8439 processes data in 16-byte chunks and pads AAD/ciphertext to the
// next 16-byte boundary before final length words, so macUpdate() rounds by 16.
const MAC_BLOCK_LEN = 16;
const ARX_BLOCKS = CHUNKS;
// 10 MiB AEAD buffer (4x 16-byte MAC blocks per 64-byte ARX block) matches chacha20 & aes_gcm.
const MAC_BLOCKS = CHUNKS * 4;
// Reindex the same backing store from 4-word MAC rows into 16-word ARX blocks for keystream XOR.
const ARX_MAC_BLOCKS = /* @__PURE__ */ (() => MAC_BLOCKS / 4)();
type ArxState = StructSpec<{
  counter: ScalarSpec<'u64', unknown>;
  sigma: ArraySpec<ScalarSpec<'u32', unknown>, readonly [4]>;
  key: ArraySpec<ScalarSpec<'u32', unknown>, readonly [8]>;
  nonce: ArraySpec<ScalarSpec<'u32', unknown>, readonly [number]>;
}>;
type ArxSegs = {
  state: ArxState;
};
type ArxScope = Pick<Scope, 'types' | 'getType' | 'flags' | 'doN'> & {
  memory: { state: { sigma: Pick<MemorySurface<ArxSegs>['state']['sigma'], 'get'> } };
};

type MacSegs = {
  state: StructSpec<{
    aadLen: ScalarSpec<'u64', unknown>;
    dataLen: ScalarSpec<'u64', unknown>;
  }>;
  buffer: ArraySpec<ScalarSpec<'u32', unknown>, readonly [number, number]>;
};
type MacFns = {
  macBlocksAt: FnDef<['u32', 'u32', 'u32', 'u32'], void>;
  macPadAt: FnDef<['u32', 'u32', 'u32'], void>;
};
type MacScope = Pick<Scope, 'types' | 'ifElse'> & {
  functions: Scope<{}, MacFns>['functions'];
};

type ArxCfg = {
  name: string;
  nonceWords: number;
  initState: (
    f: ArxScope,
    lanes: number,
    k: Val<'u32', unknown>[],
    n: Val<'u32', unknown>[]
  ) => Val<'u32', unknown>[];
  applyCounter: (cur: Val<'u32', unknown>[], cnt32: Val<'u32', unknown>[]) => void;
  core: (f: ArxScope, lanes: number, state: Val<'u32', unknown>[], rounds: number) => void;
  derive: {
    nonceWords: number;
    initState: (
      f: ArxScope,
      lanes: number,
      k: Val<'u32', unknown>[],
      n: Val<'u32', unknown>[]
    ) => Val<'u32', unknown>[];
    core: (f: ArxScope, lanes: number, state: Val<'u32', unknown>[], rounds: number) => void;
    outIdx: number[];
  };
};

const mkVec4 = (
  u32x4: GetOps<'u32x4'>,
  a: Val<'u32'>,
  b: Val<'u32'>,
  c: Val<'u32'>,
  d: Val<'u32'>
) => u32x4.replaceLane(u32x4.replaceLane(u32x4.replaceLane(u32x4.splat(a), 1, b), 2, c), 3, d);

export const chachaCore = (
  f: Pick<Scope, 'getType' | 'types' | 'flags' | 'doN'>,
  lanes: number,
  X: Val<'u32', unknown>[],
  rounds: number,
  add: boolean
) => {
  const doubleCount = rounds >>> 1;
  if (lanes === 1 && f.flags.nativeSIMD) {
    const { u32x4 } = f.types;
    const x = X as Val<'u32'>[];
    const i0 = mkVec4(u32x4, x[0], x[1], x[2], x[3]);
    const i1 = mkVec4(u32x4, x[4], x[5], x[6], x[7]);
    const i2 = mkVec4(u32x4, x[8], x[9], x[10], x[11]);
    const i3 = mkVec4(u32x4, x[12], x[13], x[14], x[15]);
    const step = (
      r0: Val<'u32x4'>,
      r1: Val<'u32x4'>,
      r2: Val<'u32x4'>,
      r3: Val<'u32x4'>
    ): [Val<'u32x4'>, Val<'u32x4'>, Val<'u32x4'>, Val<'u32x4'>] => {
      // Column round (all 4 quarter-rounds in parallel).
      r0 = u32x4.add(r0, r1);
      r3 = u32x4.rotl(u32x4.xor(r3, r0), 16);
      r2 = u32x4.add(r2, r3);
      r1 = u32x4.rotl(u32x4.xor(r1, r2), 12);
      r0 = u32x4.add(r0, r1);
      r3 = u32x4.rotl(u32x4.xor(r3, r0), 8);
      r2 = u32x4.add(r2, r3);
      r1 = u32x4.rotl(u32x4.xor(r1, r2), 7);
      // Diagonal align.
      r1 = u32x4.shuffleLanes(r1, r1, [1, 2, 3, 0]);
      r2 = u32x4.shuffleLanes(r2, r2, [2, 3, 0, 1]);
      r3 = u32x4.shuffleLanes(r3, r3, [3, 0, 1, 2]);
      // Diagonal round.
      r0 = u32x4.add(r0, r1);
      r3 = u32x4.rotl(u32x4.xor(r3, r0), 16);
      r2 = u32x4.add(r2, r3);
      r1 = u32x4.rotl(u32x4.xor(r1, r2), 12);
      r0 = u32x4.add(r0, r1);
      r3 = u32x4.rotl(u32x4.xor(r3, r0), 8);
      r2 = u32x4.add(r2, r3);
      r1 = u32x4.rotl(u32x4.xor(r1, r2), 7);
      // Un-align.
      r1 = u32x4.shuffleLanes(r1, r1, [3, 0, 1, 2]);
      r2 = u32x4.shuffleLanes(r2, r2, [2, 3, 0, 1]);
      r3 = u32x4.shuffleLanes(r3, r3, [1, 2, 3, 0]);
      return [r0, r1, r2, r3];
    };
    let [r0, r1, r2, r3] = f.doN([i0, i1, i2, i3], doubleCount, (_i, a, b, c, d) =>
      step(a, b, c, d)
    );
    if (add) {
      r0 = u32x4.add(r0, i0);
      r1 = u32x4.add(r1, i1);
      r2 = u32x4.add(r2, i2);
      r3 = u32x4.add(r3, i3);
    }
    const rows = [r0, r1, r2, r3];
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) X[r * 4 + c] = u32x4.extractLane(rows[r], c);
    }
    return;
  }
  const T = f.getType('u32', lanes);
  const doubleRound = (Y: Val<'u32', unknown>[]) => {
    const qr = (a: number, b: number, c: number, d: number) => {
      Y[a] = T.add(Y[a], Y[b]);
      Y[d] = T.rotl(T.xor(Y[d], Y[a]), 16);
      Y[c] = T.add(Y[c], Y[d]);
      Y[b] = T.rotl(T.xor(Y[b], Y[c]), 12);
      Y[a] = T.add(Y[a], Y[b]);
      Y[d] = T.rotl(T.xor(Y[d], Y[a]), 8);
      Y[c] = T.add(Y[c], Y[d]);
      Y[b] = T.rotl(T.xor(Y[b], Y[c]), 7);
    };
    qr(0, 4, 8, 12);
    qr(1, 5, 9, 13);
    qr(2, 6, 10, 14);
    qr(3, 7, 11, 15);
    qr(0, 5, 10, 15);
    qr(1, 6, 11, 12);
    qr(2, 7, 8, 13);
    qr(3, 4, 9, 14);
    return Y;
  };
  let Y: Val<'u32', unknown>[];
  if (f.flags.native64bit && doubleCount > 1) {
    Y = f.doN([...X], doubleCount, (_i, ...cur) => doubleRound([...cur]));
  } else {
    Y = [...X];
    for (let i = 0; i < doubleCount; i++) doubleRound(Y);
  }
  // This core runs ChaCha double rounds; current callers only expose even-round variants.
  // `add=false` reuses the post-round state directly for HChaCha-style derivation.
  for (let i = 0; i < 16; i++) X[i] = add ? T.add(X[i], Y[i]) : Y[i];
};

export const salsaCore = (
  f: Pick<Scope, 'getType' | 'types' | 'flags' | 'doN'>,
  lanes: number,
  X: Val<'u32', unknown>[],
  rounds: number,
  add: boolean,
  roll = rounds > 8
) => {
  const T = f.getType('u32', lanes);
  const doubleCount = rounds >>> 1;
  // 4-way stage-interleaved Salsa20 double-round exposes full 4x ILP on scalar and SIMD lanes.
  const COLS: readonly [number, number, number, number][] = [
    [4, 8, 12, 0],
    [9, 13, 1, 5],
    [14, 2, 6, 10],
    [3, 7, 11, 15],
  ];
  const ROWS: readonly [number, number, number, number][] = [
    [1, 2, 3, 0],
    [6, 7, 4, 5],
    [11, 8, 9, 10],
    [12, 13, 14, 15],
  ];
  const doubleRound = (Y: Val<'u32', unknown>[]) => {
    const qr4 = (q: readonly [number, number, number, number][]) => {
      for (let k = 0; k < 4; k++) {
        const [a, , c, d] = q[k];
        Y[a] = T.xor(Y[a], T.rotl(T.add(Y[d], Y[c]), 7));
      }
      for (let k = 0; k < 4; k++) {
        const [a, b, , d] = q[k];
        Y[b] = T.xor(Y[b], T.rotl(T.add(Y[a], Y[d]), 9));
      }
      for (let k = 0; k < 4; k++) {
        const [a, b, c] = q[k];
        Y[c] = T.xor(Y[c], T.rotl(T.add(Y[b], Y[a]), 13));
      }
      for (let k = 0; k < 4; k++) {
        const [, b, c, d] = q[k];
        Y[d] = T.xor(Y[d], T.rotl(T.add(Y[c], Y[b]), 18));
      }
    };
    qr4(COLS);
    qr4(ROWS);
    return Y;
  };
  let Y: Val<'u32', unknown>[];
  if (roll && f.flags.native64bit && doubleCount > 1) {
    Y = f.doN([...X], doubleCount, (_i, ...cur) => doubleRound([...cur]));
  } else {
    Y = [...X];
    for (let i = 0; i < doubleCount; i++) doubleRound(Y);
  }
  // This core runs Salsa double rounds; current callers only expose even-round variants.
  // `add=false` reuses the post-round state directly for HSalsa-style derivation.
  for (let i = 0; i < 16; i++) X[i] = add ? T.add(X[i], Y[i]) : Y[i];
};

const genArx = (type: TypeName, opts: { rounds: number }, cfg: ArxCfg) => {
  const mod = new Module(cfg.name)
    .mem(
      'state',
      struct({
        counter: 'u64',
        sigma: array('u32', {}, 4),
        key: array('u32', {}, 8),
        nonce: array('u32', {}, cfg.nonceWords),
      })
    )
    .mem('buffer', array('u32', {}, ARX_BLOCKS, 16))
    .mem(
      'derive',
      struct({
        nonce: array('u32', {}, cfg.derive.nonceWords),
        out: array('u32', {}, 8),
      })
    )
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8().zero();
      f.memory.derive.as8().zero();
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .batchFn(
      'processBlocks',
      { lanes: getLanes(type), perThread: MIN_PER_THREAD, split: true },
      ['u32', 'u32', 'u32'],
      (f, lanes, batchPos, blocks, _isLast, _left, bufOff) => {
        const T = f.getType('u32', lanes);
        const u64T = f.getType('u64', lanes);
        const { u32, u64 } = f.types;
        const { key, nonce, counter } = f.memory.state;
        const buffer = f.memory.buffer.lanes(lanes).reshape(ARX_BLOCKS, 16);
        const k = key.get();
        const n = nonce.get();
        const state = cfg.initState(f, lanes, k, n);
        f.doN1([u64.add(counter.get(), u64.fromN('u32', batchPos))], blocks, (chunkPos, curCnt) => {
          const curState = [...state];
          const cnt64 = u64T.add(u64T.fromN('u64', curCnt), u64T.laneOffsets());
          cfg.applyCounter(curState, T.from(u64T.name, cnt64));
          cfg.core(f, lanes, curState, opts.rounds);
          const block = buffer[u32.add(bufOff, u32.add(batchPos, chunkPos))];
          block.set(block.get().map((i, j) => T.xor(i, curState[j])));
          return [u64.add(curCnt, u64.const(lanes))];
        });
      }
    )
    .fn('encryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32, u64 } = f.types;
      f.functions.processBlocks.call(
        u32.const(0),
        blocks,
        u32.const(1),
        isLast,
        left,
        u32.const(0)
      );
      f.memory.state.counter.mut.add(u64.fromN('u32', blocks));
    })
    .fn('decryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32, u64 } = f.types;
      f.functions.processBlocks.call(
        u32.const(0),
        blocks,
        u32.const(1),
        isLast,
        left,
        u32.const(0)
      );
      f.memory.state.counter.mut.add(u64.fromN('u32', blocks));
    })
    .fn('encryptBlocksStart', ['u32', 'u32'], 'u32', (f, bufOff, blocks) => {
      const { u32 } = f.types;
      if (!f.flags.threads) {
        f.functions.processBlocks.call(
          u32.const(0),
          blocks,
          u32.const(1),
          u32.const(0),
          u32.const(0),
          bufOff
        );
        return u32.const(0);
      }
      const [mask] = (f.functions as any).processBlocks_start.call(
        u32.const(0),
        blocks,
        u32.const(1),
        u32.const(0),
        u32.const(0),
        bufOff
      );
      return mask;
    })
    .fn(
      'encryptBlocksJoin',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, mask, _bufOff, blocks, _isLast, _left) => {
        const { u64 } = f.types;
        if (f.flags.threads) (f.functions as any)._worker_join.call(mask);
        f.memory.state.counter.mut.add(u64.fromN('u32', blocks));
      }
    )
    .fn('decryptBlocksStart', ['u32', 'u32'], 'u32', (f, bufOff, blocks) => {
      return f.functions.encryptBlocksStart.call(bufOff, blocks)[0];
    })
    .fn(
      'decryptBlocksJoin',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, mask, bufOff, blocks, isLast, left) => {
        f.functions.encryptBlocksJoin.call(mask, bufOff, blocks, isLast, left);
      }
    )
    .fn('derive', [], 'void', (f) => {
      const lanes = 1;
      const T = f.getType('u32', lanes);
      const { key } = f.memory.state;
      const { nonce, out } = f.memory.derive;
      const k = key.get();
      const n = nonce.get();
      const state = cfg.derive!.initState(f, lanes, k, n);
      cfg.derive.core(f, lanes, state, opts.rounds);
      out.set(cfg.derive.outIdx.map((i) => T.fromN('u32', state[i])));
    });

  // Stream ARX modes xor the same keystream in both directions; encrypt/decrypt share
  // processBlocks and differ only in the caller-side framing around this module.
  return mod;
};

export const genSalsa = (type: TypeName, opts: { rounds: number }) => {
  return genArx(type, opts, {
    name: 'salsa',
    nonceWords: 2,
    initState: (f, lanes, k, n) => {
      const T = f.getType('u32', lanes);
      const { u32 } = f.types;
      const s = f.memory.state.sigma.get();
      // Initial state of Salsa:
      // "expa" Key     Key     Key
      // Key    "nd 3"  Nonce   Nonce
      // Pos.   Pos.    "2-by"  Key
      // Key    Key     Key     "te k"
      return [
        s[0],
        ...k.slice(0, 4),
        s[1],
        n[0],
        n[1],
        u32.const(0),
        u32.const(0),
        s[2],
        ...k.slice(4, 8),
        s[3],
      ].map((i) => T.fromN('u32', i));
    },
    applyCounter: (cur, cnt32) => {
      for (let i = 0; i < cnt32.length; i++) cur[8 + i] = cnt32[i];
    },
    core: (f, lanes, state, r) => salsaCore(f, lanes, state, r, true),
    derive: {
      nonceWords: 4,
      initState: (f, lanes, k, n) => {
        const T = f.getType('u32', lanes);
        const s = f.memory.state.sigma.get();
        return [s[0], ...k.slice(0, 4), s[1], ...n, s[2], ...k.slice(4, 8), s[3]].map((i) =>
          T.fromN('u32', i)
        );
      },
      core: (f, lanes, state, r) => salsaCore(f, lanes, state, r, false),
      // HSalsa20 derives the XSalsa20 subkey from words 0, 5, 10, 15 and 6..9 after the rounds.
      outIdx: [0, 5, 10, 15, 6, 7, 8, 9],
    },
  });
};

export const genChacha = (type: TypeName, opts: { rounds: number }) => {
  return genArx(type, opts, {
    name: 'chacha',
    nonceWords: 3,
    initState: (f, lanes, k, n) => {
      const T = f.getType('u32', lanes);
      const { u32 } = f.types;
      const s = f.memory.state.sigma.get();
      // Initial state of ChaCha:
      // "expa"   "nd 3"  "2-by"  "te k"
      // Key      Key     Key     Key
      // Key      Key     Key     Key
      // Counter  Counter Nonce   Nonce
      return [...s, ...k, u32.const(0), ...n].map((i) => T.fromN('u32', i));
    },
    applyCounter: (cur, cnt32) => {
      cur[12] = cnt32[0];
    },
    core: (f, lanes, state, r) => chachaCore(f, lanes, state, r, true),
    derive: {
      nonceWords: 4,
      initState: (f, lanes, k, n) => {
        const T = f.getType('u32', lanes);
        const s = f.memory.state.sigma.get();
        return [...s, ...k, ...n].map((i) => T.fromN('u32', i));
      },
      core: (f, lanes, state, r) => chachaCore(f, lanes, state, r, false),
      // HChaCha20 derives the XChaCha20 subkey from words 0..3 and 12..15 after the rounds.
      outIdx: [0, 1, 2, 3, 12, 13, 14, 15],
    },
  });
};

// RFC 8439 §2.8.1 pad16(x): when the last stream block is partial, clear the
// unused keystream tail so later MAC padding sees zero octets instead of stream bytes.
const zeroTail = (
  f: Pick<Scope, 'types' | 'ifElse'> & {
    memory: { buffer: Pick<MemorySurface<MacSegs>['buffer'], 'as8'> };
  },
  base: Val<'u32'>,
  bytes: Val<'u32'>,
  isLast: Val<'u32'>,
  left: Val<'u32'>
) => {
  const { u32 } = f.types;
  f.ifElse(u32.and(isLast, u32.ne(left, u32.const(0))), [], () => {
    f.memory.buffer.as8().range(u32.add(base, bytes), left).fill(0);
  });
};

// RFC 8439 AEAD MACs ciphertext || pad16(ciphertext); secretbox-style callers
// instead MAC raw ciphertext and keep Poly1305's short-final-block path.
const macUpdate = (f: MacScope, base: Val<'u32'>, bytes: Val<'u32'>, withLeft: boolean) => {
  const { u32 } = f.types;
  const macBlocks = u32.div(u32.add(bytes, u32.const(15)), u32.const(MAC_BLOCK_LEN));
  const hasBlocks = u32.ne(macBlocks, u32.const(0));
  if (!withLeft) {
    f.functions.macBlocksAt.callIf(hasBlocks, base, macBlocks, u32.const(0), u32.const(0));
    return;
  }
  f.ifElse(hasBlocks, [], () => {
    const macLeft = u32.sub(u32.mul(macBlocks, u32.const(MAC_BLOCK_LEN)), bytes);
    const hasLeft = u32.ne(macLeft, u32.const(0));
    f.functions.macPadAt.callIf(hasLeft, base, bytes, macLeft);
    f.functions.macBlocksAt.call(
      base,
      macBlocks,
      u32.select(hasLeft, u32.const(1), u32.const(0)),
      macLeft
    );
  });
};

// For xsalsa20poly1305
export const genSalsaAead = (type: TypeName, opts: { rounds: number }) => {
  const nonceWords = 2;
  const initState = (
    f: ArxScope,
    lanes: number,
    k: Val<'u32', unknown>[],
    n: Val<'u32', unknown>[]
  ) => {
    const T = f.getType('u32', lanes);
    const { u32 } = f.types;
    const s = f.memory.state.sigma.get();
    // Initial state of Salsa:
    // "expa" Key     Key     Key
    // Key    "nd 3"  Nonce   Nonce
    // Pos.   Pos.    "2-by"  Key
    // Key    Key     Key     "te k"
    return [
      s[0],
      ...k.slice(0, 4),
      s[1],
      n[0],
      n[1],
      u32.const(0),
      u32.const(0),
      s[2],
      ...k.slice(4, 8),
      s[3],
    ].map((i) => T.fromN('u32', i));
  };
  const applyCounter = (
    f: ArxScope,
    lanes: number,
    cnt: Val<'u64', unknown>,
    cur: Val<'u32', unknown>[]
  ) => {
    const u64T = f.getType('u64', lanes);
    const T = f.getType('u32', lanes);
    // Salsa keeps its 64-bit block counter in words 8 and 9; laneOffsets()
    // advances each batched lane to the next counter value before the core runs.
    const cnt64 = u64T.add(u64T.fromN('u64', cnt), u64T.laneOffsets());
    const cnt32 = T.from(u64T.name, cnt64);
    for (let i = 0; i < cnt32.length; i++) cur[8 + i] = cnt32[i];
  };
  const core = (f: ArxScope, lanes: number, state: Val<'u32', unknown>[], r: number) =>
    salsaCore(f, lanes, state, r, true);
  const deriveNonceWords = 4;
  const deriveInitState = (
    f: ArxScope,
    lanes: number,
    k: Val<'u32', unknown>[],
    n: Val<'u32', unknown>[]
  ) => {
    const T = f.getType('u32', lanes);
    const s = f.memory.state.sigma.get();
    // See "initial state of salsa" above
    // HSalsa replaces Salsa20's counter words with the first 16 nonce bytes
    // before deriveCore() selects words 0,5,10,15,6,7,8,9 as the XSalsa subkey.
    return [s[0], ...k.slice(0, 4), s[1], ...n, s[2], ...k.slice(4, 8), s[3]].map((i) =>
      T.fromN('u32', i)
    );
  };
  const deriveCore = (f: ArxScope, lanes: number, state: Val<'u32', unknown>[], r: number) =>
    salsaCore(f, lanes, state, r, false);
  return new Module('arx')
    .mem(
      'state',
      struct({
        counter: 'u64',
        shiftSet: array('u32', {}, 1),
        sigma: array('u32', {}, 4),
        key: array('u32', {}, 8),
        nonce: array('u32', {}, nonceWords),
        aadLen: 'u64',
        dataLen: 'u64',
        poly: polyStateSpec(),
      })
    )
    .mem('buffer', array('u32', {}, MAC_BLOCKS, 4))
    .mem(
      'derive',
      struct({
        nonce: array('u32', {}, deriveNonceWords),
        out: array('u32', {}, 8),
      })
    )
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8().zero();
      f.memory.derive.as8().zero();
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .use(poly1305Ops(false, MAC_BLOCKS))
    .fn('aadInit', [], 'void', (f) => {
      const { u64 } = f.types;
      f.memory.state.aadLen.set(u64.const(0));
      f.memory.state.dataLen.set(u64.const(0));
    })
    .fn('aadBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      const { u32 } = f.types;
      // FIXME: XSalsa20-Poly1305 secretbox has no AAD; this extension MACs zero-padded AAD
      // without a length block, so trailing-zero AAD values collide.
      f.functions.macBlocksAt.call(u32.const(0), blocks, u32.const(0), u32.const(0));
    })
    .fn('encryptInit', ['u32', 'u32'], 'void', (f, aadLo, aadHi) => {
      const { u32, u64 } = f.types;
      const { key, nonce } = f.memory.state;
      // Derive block-0 Poly1305 one-time key directly in locals without bouncing through buffer/poly.key.
      const curState = initState(f, 1, key.get(), nonce.get());
      core(f, 1, curState, opts.rounds);
      polyInitWords(f, f.memory.state.poly, curState.slice(0, 8) as Val<'u32'>[]);
      f.memory.state.poly.tag.as8('u8').zero();
      // XSalsa20-Poly1305 keeps block-0 bytes 0..31 as the Poly1305 key, so
      // ciphertext starts at byte 32 until the first chunk clears `shiftSet`.
      f.memory.state.shiftSet[0].set(u32.const(1));
      f.memory.state.counter.set(u64.const(0));
      f.memory.state.aadLen.set(u64.fromN('u32', [aadLo, aadHi]));
      f.memory.state.dataLen.set(u64.const(0));
    })
    .fn('decryptInit', ['u32', 'u32'], 'void', (f, aadLo, aadHi) => {
      f.functions.encryptInit.call(aadLo, aadHi);
    })
    .batchFn(
      'process',
      { lanes: getLanes(type), perThread: MIN_PER_THREAD },
      ['u32', 'u32'],
      (f, lanes, batchPos, blocks, _isLast, _left) => {
        const T = f.getType('u32', lanes);
        const { u32, u64 } = f.types;
        const { key, nonce, counter } = f.memory.state;
        const buffer = f.memory.buffer.lanes(lanes).reshape(ARX_MAC_BLOCKS, 16);
        const k = key.get();
        const n = nonce.get();
        const state = initState(f, lanes, k, n);
        // Thread-safe: derive the counter from (state.counter + batchPos + chunkPos).
        // Do not mutate shared state inside the batchFn.
        // encryptBlocks/decryptBlocks bump state.counter once after.
        const base = u64.add(counter.get(), u64.fromN('u32', batchPos));
        f.doN1([base], blocks, (chunkPos, curCnt) => {
          const idx = u32.add(batchPos, chunkPos);
          const curState = [...state];
          applyCounter(f, lanes, curCnt, curState);
          core(f, lanes, curState, opts.rounds);
          const b = buffer[idx];
          b.set(b.get().map((i, j) => T.xor(i, curState[j])));
          return [u64.add(curCnt, u64.const(lanes))];
        });
      }
    )
    .fn('encryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32, u64 } = f.types;
      const shiftSet = f.memory.state.shiftSet[0];
      const hasOffset = u32.ne(shiftSet.get(), u32.const(0));
      const base = u32.select(hasOffset, u32.const(32), u32.const(0));
      const bytes = u32.sub(u32.mul(blocks, u32.const(BLOCK_LEN)), left);
      f.memory.state.dataLen.mut.add(u64.fromN('u32', bytes));
      f.functions.process.call(u32.const(0), blocks, u32.const(1), isLast, left);
      f.memory.state.counter.mut.add(u64.fromN('u32', blocks));
      // Zero padded tail before MAC so AEAD uses 0x00 pad, not keystream.
      zeroTail(f, base, bytes, isLast, left);
      f.ifElse(hasOffset, [], () => {
        shiftSet.set(u32.const(0));
      });
      macUpdate(f, base, bytes, true);
    })
    .fn('decryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32, u64 } = f.types;
      const shiftSet = f.memory.state.shiftSet[0];
      const hasOffset = u32.ne(shiftSet.get(), u32.const(0));
      const base = u32.select(hasOffset, u32.const(32), u32.const(0));
      const bytes = u32.sub(u32.mul(blocks, u32.const(BLOCK_LEN)), left);
      f.memory.state.dataLen.mut.add(u64.fromN('u32', bytes));
      f.ifElse(hasOffset, [], () => {
        shiftSet.set(u32.const(0));
      });
      zeroTail(f, base, bytes, isLast, left);
      macUpdate(f, base, bytes, true);
      f.functions.process.call(u32.const(0), blocks, u32.const(1), isLast, left);
      f.memory.state.counter.mut.add(u64.fromN('u32', blocks));
    })
    .fn('tagFinish', [], 'void', (f) => {
      f.functions.macFinish.call();
    })
    .fn('derive', [], 'void', (f) => {
      const lanes = 1;
      const T = f.getType('u32', lanes);
      const { key } = f.memory.state;
      const { nonce, out } = f.memory.derive;
      const k = key.get();
      const n = nonce.get();
      const state = deriveInitState(f, lanes, k, n);
      deriveCore(f, lanes, state, opts.rounds);
      out.set([0, 5, 10, 15, 6, 7, 8, 9].map((i) => T.fromN('u32', state[i])));
    });
};

// For chacha20poly1305
export const genChachaAead = (type: TypeName, opts: { rounds: number }) => {
  return new Module('arx')
    .mem(
      'state',
      struct({
        counter: 'u64',
        sigma: array('u32', {}, 4),
        key: array('u32', {}, 8),
        nonce: array('u32', {}, 3),
        aadLen: 'u64',
        dataLen: 'u64',
        poly: polyStateSpec(),
      })
    )
    .mem('buffer', array('u32', {}, MAC_BLOCKS, 4))
    .mem('derive', struct({ nonce: array('u32', {}, 4), out: array('u32', {}, 8) }))
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8().zero();
      f.memory.derive.as8().zero();
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .use(poly1305Ops(false, MAC_BLOCKS))
    .batchFn(
      'process',
      { lanes: getLanes(type), perThread: MIN_PER_THREAD, split: true },
      ['u32', 'u32', 'u32'],
      (f, lanes, batchPos, blocks, _isLast, _left, bufOff) => {
        const T = f.getType('u32', lanes);
        const { u32, u64 } = f.types;
        const { key, nonce, counter } = f.memory.state;
        const buffer = f.memory.buffer.lanes(lanes).reshape(ARX_MAC_BLOCKS, 16);
        const k = key.get();
        const n = nonce.get();
        const s = f.memory.state.sigma.get();
        // Initial state of ChaCha:
        // "expa"   "nd 3"  "2-by"  "te k"
        // Key      Key     Key     Key
        // Key      Key     Key     Key
        // Counter  Counter Nonce   Nonce
        const state = [...s, ...k, u32.const(0), ...n].map((i) => T.fromN('u32', i));
        const base = u64.add(counter.get(), u64.fromN('u32', batchPos));
        f.doN([], blocks, (chunkPos) => {
          const idx = u32.add(batchPos, chunkPos);
          const curState = [...state];
          const cntBase = u64.add(base, u64.fromN('u32', chunkPos));
          const cnt32 = T.add(T.fromN('u32', u64.toN('u32', cntBase)), T.laneOffsets());
          curState[12] = cnt32;
          chachaCore(f, lanes, curState, opts.rounds, true);
          const b = buffer[u32.add(bufOff, idx)];
          const block = b.get();
          for (let i = 0; i < block.length; i++) block[i] = T.xor(block[i], curState[i]);
          b.set(block);
          return [];
        });
      }
    )
    .fn('aadInit', [], 'void', (f) => {
      const { u64 } = f.types;
      f.memory.state.aadLen.set(u64.const(0));
      f.memory.state.dataLen.set(u64.const(0));
    })
    .fn('aadBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      const { u32 } = f.types;
      f.functions.macBlocksAt.call(u32.const(0), blocks, u32.const(0), u32.const(0));
    })
    .fn('encryptInit', ['u32', 'u32'], 'void', (f, aadLo, aadHi) => {
      const { u32, u64 } = f.types;
      const { key, nonce, sigma } = f.memory.state;
      // Derive block-0 Poly1305 one-time key directly in locals (counter = 0).
      const curState: Val<'u32'>[] = [...sigma.get(), ...key.get(), u32.const(0), ...nonce.get()];
      chachaCore(f, 1, curState, opts.rounds, true);
      polyInitWords(f, f.memory.state.poly, curState.slice(0, 8));
      f.memory.state.poly.tag.as8('u8').zero();
      // RFC 8439 AEAD uses block 0 only for the Poly1305 one-time key;
      // payload encryption starts at counter 1.
      f.memory.state.counter.set(u64.const(1));
      f.memory.state.aadLen.set(u64.fromN('u32', [aadLo, aadHi]));
      f.memory.state.dataLen.set(u64.const(0));
    })
    .fn('decryptInit', ['u32', 'u32'], 'void', (f, aadLo, aadHi) => {
      f.functions.encryptInit.call(aadLo, aadHi);
    })
    .fn('encryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32, u64 } = f.types;
      const bytes = u32.sub(u32.mul(blocks, u32.const(BLOCK_LEN)), left);
      f.memory.state.dataLen.mut.add(u64.fromN('u32', bytes));
      const cnt = f.memory.state.counter.get();
      f.functions.process.call(u32.const(0), blocks, u32.const(1), isLast, left, u32.const(0));
      f.memory.state.counter.set(u64.add(cnt, u64.fromN('u32', blocks)));
      // Zero padded tail before MAC so AEAD uses 0x00 pad, not keystream.
      zeroTail(f, u32.const(0), bytes, isLast, left);
      macUpdate(f, u32.const(0), bytes, false);
    })
    .fn('encryptBlocksStart', ['u32', 'u32'], 'u32', (f, bufOff, blocks) => {
      const { u32 } = f.types;
      if (!f.flags.threads) {
        f.functions.process.call(
          u32.const(0),
          blocks,
          u32.const(1),
          u32.const(0),
          u32.const(0),
          bufOff
        );
        return u32.const(0);
      }
      const [mask] = (f.functions as any).process_start.call(
        u32.const(0),
        blocks,
        u32.const(1),
        u32.const(0),
        u32.const(0),
        bufOff
      );
      return mask;
    })
    .fn(
      'encryptBlocksJoin',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, mask, bufOff, blocks, isLast, left) => {
        const { u32, u64 } = f.types;
        if (f.flags.threads) (f.functions as any)._worker_join.call(mask);
        const bytes = u32.sub(u32.mul(blocks, u32.const(BLOCK_LEN)), left);
        const baseBytes = u32.mul(bufOff, u32.const(BLOCK_LEN));
        f.memory.state.dataLen.mut.add(u64.fromN('u32', bytes));
        f.memory.state.counter.mut.add(u64.fromN('u32', blocks));
        zeroTail(f, baseBytes, bytes, isLast, left);
        macUpdate(f, baseBytes, bytes, false);
      }
    )
    .fn('decryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32, u64 } = f.types;
      const bytes = u32.sub(u32.mul(blocks, u32.const(BLOCK_LEN)), left);
      f.memory.state.dataLen.mut.add(u64.fromN('u32', bytes));
      zeroTail(f, u32.const(0), bytes, isLast, left);
      macUpdate(f, u32.const(0), bytes, false);
      const cnt = f.memory.state.counter.get();
      f.functions.process.call(u32.const(0), blocks, u32.const(1), isLast, left, u32.const(0));
      f.memory.state.counter.set(u64.add(cnt, u64.fromN('u32', blocks)));
    })
    .fn('tagFinish', [], 'void', (f) => {
      const { u32 } = f.types;
      // RFC 8439 §2.8.1 appends LE64(aadLen) || LE64(ciphertextLen) as the
      // final Poly1305 block after aad/ciphertext padding.
      f.memory.buffer[0].set([
        ...u32.from('u64', f.memory.state.aadLen.get()),
        ...u32.from('u64', f.memory.state.dataLen.get()),
      ]);
      f.functions.macBlocksAt.call(u32.const(0), u32.const(1), u32.const(0), u32.const(0));
      f.functions.macFinish.call();
    })
    .fn('derive', [], 'void', (f) => {
      const lanes = 1;
      const T = f.getType('u32', lanes);
      const { key } = f.memory.state;
      const { nonce, out } = f.memory.derive;
      const k = key.get();
      const n = nonce.get();
      const s = f.memory.state.sigma.get();
      const state = [...s, ...k, ...n].map((i) => T.fromN('u32', i));
      chachaCore(f, lanes, state, opts.rounds, false);
      out.set([0, 1, 2, 3, 12, 13, 14, 15].map((i) => T.fromN('u32', state[i])));
    });
};

// AES
// ---

type AesDir = 'encrypt' | 'decrypt';

// FIPS 197: AES-128/192/256 all use a fixed 128-bit block size, i.e. 16 bytes.
export const AES_BLOCK_LEN = 16;
// Keep the shared ~10MB CHUNKS budget: one 64-byte chunk maps to four 16-byte AES blocks.
export const AES_BLOCKS = /* @__PURE__ */ (() => CHUNKS * 4)(); // for tree-shaking
// FIPS 197: Nk is 4/6/8 words for AES-128/192/256, so 8 words covers AES-256.
export const KEY_LEN_MAX = 8;
// FIPS 197: Nr is 10/12/14 for AES-128/192/256, so 14 rounds covers AES-256.
const MAX_ROUNDS = 14;
// Max expanded AES key size in u32 words: (rounds + 1) * 4, worst-case AES-256 (14 rounds).
export const EXPANDED_KEY_MAX = /* @__PURE__ */ (() => (MAX_ROUNDS + 1) * 4)();

// These top-level shape descriptors are metadata only;
// mark the builder calls pure so unused cipher modules can drop out.
const aesTable = /* @__PURE__ */ struct({
  // Byte S-box. For `decrypt`, this holds the inverse S-box.
  // Stored in 64 u32 lanes so `.as8('u8')` exposes all 256 byte entries.
  sbox: /* @__PURE__ */ array('u32', {}, 64),
  T0: /* @__PURE__ */ array('u32', {}, 256),
  T1: /* @__PURE__ */ array('u32', {}, 256),
  T2: /* @__PURE__ */ array('u32', {}, 256),
  T3: /* @__PURE__ */ array('u32', {}, 256),
});

// Shared AES constants: encrypt/decrypt S-box + T-table packs, four u32 lanes
// for 16 byte-addressable Rcon powers, and a one-word lazy-init guard.
export const aesConsts = /* @__PURE__ */ struct({
  encrypt: aesTable,
  decrypt: aesTable,
  xPowers: /* @__PURE__ */ array('u32', {}, 4),
  inited: 'u32',
});

type AesScope = Pick<Scope, 'types' | 'doN' | 'doN1' | 'ifElse'> & {
  memory: { constants: MemorySurface<typeof aesConsts.fields> };
};

// Define an AES block-processing batchFn that follows the batchFn-only calling convention.
//
// - `lanes` is always 1 for t-tables (no SIMD lane plumbing here).
// - `iters` are clamped by kernel from `(blocks - base)` so there are no trailing
//   calls/branches and no duplicated AES call sites inside a single function body.
// - `blocks` is passed as the first runtime input so the kernel can clamp correctly.
// Callers pass explicit module and state types to avoid recursively inferring the whole Module.
export const aesBatchFn = <
  Name extends string,
  F extends FnRegistry,
  M extends Segs & {
    state: StructSpec<{
      rounds: ScalarSpec<'u32'>;
      expandedKey: ArraySpec<ScalarSpec<'u32'>, readonly [number]>;
    }>;
    constants: typeof aesConsts;
  },
  Ctx extends Shape,
>(
  mod: Module<M, F>,
  name: Name,
  dir: AesDir,
  init: (f: Scope<M, F>, batchPos: Val<'u32'>, perBatch: Val<'u32'>, blocks: Val<'u32'>) => Ctx,
  cb: (
    f: Scope<M, F>,
    ctx: Ctx,
    processBlock: (in4: Val<'u32'>[]) => Val<'u32'>[],
    pos: Val<'u32'>
  ) => Ctx
) => {
  const innerName = `_${name}` as `_${Name}`;
  // Wrap in an internal fn so batchFn(lanes: 1) doesn't emit a dead len%1 duplicate body under SIMD.
  return mod
    .fn(
      innerName,
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, perBatch, blocks, bufOff) => {
        const { u32 } = f.types;
        const base = u32.mul(batchPos, perBatch);
        const rem = u32.sub(blocks, base);
        const iters = u32.select(u32.lt(rem, perBatch), rem, perBatch);
        const roundsVal = f.memory.state.rounds.get();
        const expKey = f.memory.state.expandedKey;
        const ctx0 = init(f as any, batchPos, perBatch, blocks);
        aesWithBlock(f, dir, roundsVal, expKey, (processBlock) => {
          f.doN1([ctx0], iters, (i: Val<'u32'>, ctx: Ctx) => {
            const pos = u32.add(bufOff, u32.add(base, i));
            return [cb(f as any, ctx, processBlock, pos)];
          });
        });
      }
    )
    .batchFn(
      name,
      { lanes: 1, perThread: MIN_PER_THREAD, split: true },
      ['u32', 'u32'],
      (f, _lanes, batchPos, perBatch, blocks, bufOff) => {
        (f.functions as any)[innerName].call(batchPos, perBatch, blocks, bufOff);
      }
    );
};

type AesKeyStateSpec = StructSpec<{
  key: ArraySpec<ScalarSpec<'u32'>, readonly [number]>;
  tmp: ArraySpec<ScalarSpec<'u32'>, readonly [number]>;
  expandedKey: ArraySpec<ScalarSpec<'u32'>, readonly [number]>;
  rounds: ScalarSpec<'u32'>;
}>;

// Common AES key initialization boilerplate (reused by many non-AEAD modes).
//
// mkCipher never calls `mod.init()`, so table init must happen in encryptInit/decryptInit.
// For stream-like modes (CTR/CFB/OFB), decryption uses the encrypt schedule;
// set `withDecrypt=false` to make decryptInit delegate to encryptInit.
export const aesInitKeys =
  (opts: { withDecrypt?: boolean } = {}) =>
  <M extends Segs & { state: AesKeyStateSpec; constants: typeof aesConsts }, F extends FnRegistry>(
    mod: Module<M, F>
  ) =>
    mod
      .fn('initTables', [], 'void', (f) => {
        aesInitTables(f);
      })
      .fn('encryptInit', ['u32'], 'void', (f, len) => {
        f.functions.initTables.call();
        aesKeyInitEnc(
          f,
          len,
          f.memory.state.key,
          f.memory.state.tmp,
          f.memory.state.expandedKey,
          f.memory.state.rounds
        );
      })
      .fn('decryptInit', ['u32'], 'void', (f, len) => {
        if (opts.withDecrypt === false) {
          f.functions.initTables.call();
          aesKeyInitEnc(
            f,
            len,
            f.memory.state.key,
            f.memory.state.tmp,
            f.memory.state.expandedKey,
            f.memory.state.rounds
          );
          return;
        }
        f.functions.initTables.call();
        const { u32 } = f.types;
        const constants = f.memory.constants;
        const dec = constants.decrypt;
        const roundsState = f.memory.state.rounds;
        const expandedKey = f.memory.state.expandedKey;
        // FIPS 197 EQINVCIPHER / KEYEXPANSIONEIC: keep the first/last round keys, reverse the
        // round-key blocks in place, and apply INVMIXCOLUMNS only to the inner rounds.
        const applyInvMix = (u32: GetOps<'u32'>, x: Val<'u32'>) => {
          const sb = constants.encrypt.sbox.as8('u8');
          const b0 = u32.fromN('u8', sb[u32.and(x, u32.const(0xff))].get());
          const b1 = u32.fromN('u8', sb[u32.and(u32.shr(x, 8), u32.const(0xff))].get());
          const b2 = u32.fromN('u8', sb[u32.and(u32.shr(x, 16), u32.const(0xff))].get());
          const b3 = u32.fromN('u8', sb[u32.shr(x, 24)].get());
          return u32.xor(
            u32.xor(dec.T0[b0].get(), dec.T1[b1].get()),
            u32.xor(dec.T2[b2].get(), dec.T3[b3].get())
          );
        };
        const Nkf = aesExpandKey(
          f,
          len,
          f.memory.state.key,
          expandedKey,
          constants.encrypt.sbox,
          constants.xPowers,
          roundsState
        )[1];
        const halfBlocks = u32.shr(u32.add(roundsState.get(), u32.const(1)), 1);
        f.doN([], halfBlocks, (bi: Val<'u32'>) => {
          const i = u32.shl(bi, 2);
          const j = u32.sub(u32.sub(Nkf, u32.const(4)), i);
          for (let k = 0; k < 4; k++) {
            const ik = u32.add(i, u32.const(k));
            const jk = u32.add(j, u32.const(k));
            const a = expandedKey[ik].get();
            expandedKey[ik].set(expandedKey[jk].get());
            expandedKey[jk].set(a);
          }
          return [];
        });
        f.doN([], u32.sub(Nkf, u32.const(8)), (ri: Val<'u32'>) => {
          const i = u32.add(ri, u32.const(4));
          expandedKey[i].set(applyInvMix(u32, expandedKey[i].get()));
          return [];
        });
      });

// PKCS#7 for 16-byte blocks. Exposes module fns used by mkCipher when CipherDef.padding=true.
export const PCKS7 =
  () =>
  <
    M extends Segs & { buffer: ArraySpec<ScalarSpec<'u32'>, readonly [number, ...number[]]> },
    F extends FnRegistry,
  >(
    mod: Module<M, F>
  ) =>
    mod
      .fn('addPadding', ['u32', 'u32', 'u32'], 'u32', (f, take, left, blockLen) => {
        const { u32 } = f.types;
        const buffer = f.memory.buffer.as8('u8');
        const pad = u32.select(u32.eq(left, u32.const(0)), blockLen, left);
        const padBlocks = u32.select(u32.eq(left, u32.const(0)), u32.const(1), u32.const(0));
        for (let i = 0; i < 16; i++) {
          const ok = u32.lt(u32.const(i), pad);
          const idx = u32.add(take, u32.const(i));
          const cur = u32.fromN('u8', buffer[idx].get());
          buffer[idx].set(u32.castTo('u8', u32.select(ok, pad, cur)));
        }
        return padBlocks;
      })
      .fn('verifyPadding', ['u32', 'u32'], 'u32', (f, len, blockLen) => {
        const { u32 } = f.types;
        const buffer = f.memory.buffer.as8('u8');
        let bad = u32.or(u32.eq(len, u32.const(0)), u32.ne(u32.rem(len, blockLen), u32.const(0)));
        const last = u32.fromN('u8', buffer[u32.sub(len, u32.const(1))].get());
        bad = u32.or(bad, u32.or(u32.eq(last, u32.const(0)), u32.gt(last, blockLen)));
        let badBytes = u32.const(0);
        for (let i = 0; i < 16; i++) {
          const ok = u32.lt(u32.const(i), last);
          const idx = u32.sub(len, u32.add(u32.const(i), u32.const(1)));
          const cur = u32.fromN('u8', buffer[idx].get());
          badBytes = u32.or(badBytes, u32.and(ok, u32.ne(cur, last)));
        }
        bad = u32.or(bad, badBytes);
        return u32.select(bad, u32.const(0), last);
      });

export const roundBlocks = (
  f: Pick<Scope, 'types' | 'ifElse'>,
  round: Val<'u32'>,
  dir: AesDir,
  doMac: () => void,
  doCtr: () => void
) => {
  const { u32 } = f.types;
  // SIV-family round 0 is asymmetric: encrypt authenticates plaintext before CTR, while decrypt
  // runs CTR first so the candidate plaintext can be re-authenticated against the supplied tag/IV.
  if (dir === 'encrypt') {
    f.ifElse(u32.eq(round, u32.const(0)), [], doMac);
    f.ifElse(u32.ne(round, u32.const(0)), [], doCtr);
    return;
  }
  f.ifElse(u32.eq(round, u32.const(0)), [], doCtr);
  f.ifElse(u32.ne(round, u32.const(0)), [], doMac);
};

export type MemU32 = MemorySurface<{ mem: ArraySpec<ScalarSpec<'u32'>, readonly [number]> }>['mem'];
export type MemU32Scalar = MemorySurface<{ mem: ScalarSpec<'u32'> }>['mem'];

const applySbox = (
  u32: GetOps<'u32'>,
  sbox: MemU32,
  s0: Val<'u32'>,
  s1: Val<'u32'>,
  s2: Val<'u32'>,
  s3: Val<'u32'>
) => {
  // Caller passes words already permuted for ShiftRows/InvShiftRows; rebuild one state word by
  // S-boxing byte 0/1/2/3 from successive source words.
  const sb = sbox.as8('u8');
  const b0 = u32.fromN('u8', sb[u32.and(s0, u32.const(0xff))].get());
  const b1 = u32.shl(u32.fromN('u8', sb[u32.and(u32.shr(s1, 8), u32.const(0xff))].get()), 8);
  const b2 = u32.shl(u32.fromN('u8', sb[u32.and(u32.shr(s2, 16), u32.const(0xff))].get()), 16);
  const b3 = u32.shl(u32.fromN('u8', sb[u32.shr(s3, 24)].get()), 24);
  return u32.or(u32.or(b0, b1), u32.or(b2, b3));
};

const subWord = (u32: GetOps<'u32'>, sbox: MemU32, n: Val<'u32'>) => {
  // KEYEXPANSION SUBWORD(): apply the S-box to each byte of one word without the
  // cross-word byte reshuffle used by applySbox(...) in the final AES round.
  const sb = sbox.as8('u8');
  const b0 = u32.fromN('u8', sb[u32.and(n, u32.const(0xff))].get());
  const b1 = u32.shl(u32.fromN('u8', sb[u32.and(u32.shr(n, 8), u32.const(0xff))].get()), 8);
  const b2 = u32.shl(u32.fromN('u8', sb[u32.and(u32.shr(n, 16), u32.const(0xff))].get()), 16);
  const b3 = u32.shl(u32.fromN('u8', sb[u32.shr(n, 24)].get()), 24);
  return u32.or(u32.or(b0, b1), u32.or(b2, b3));
};

// Division-free in-place AES-128/192/256 key expansion directly into `expandedKey`.
const aesExpandKey = (
  f: Pick<Scope, 'types' | 'doN' | 'doN1' | 'ifElse'>,
  len: Val<'u32'>,
  key: MemU32,
  expandedKey: MemU32,
  sbox: MemU32,
  xP: MemU32,
  roundsState: MemU32Scalar
) => {
  const { u32 } = f.types;
  const xp8 = xP.as8('u8');
  const is16 = u32.eq(len, u32.const(16));
  const is24 = u32.eq(len, u32.const(24));
  const Nk = u32.select(is16, u32.const(4), u32.select(is24, u32.const(6), u32.const(8)));
  const rounds = u32.select(is16, u32.const(10), u32.select(is24, u32.const(12), u32.const(14)));
  const Nkf = u32.shl(u32.add(rounds, u32.const(1)), 2);
  roundsState.set(rounds);
  const rotSub = (w: Val<'u32'>, rconIdx: Val<'u32'>) =>
    u32.xor(subWord(u32, sbox, u32.rotr(w, 8)), u32.fromN('u8', xp8[rconIdx].get()));
  f.ifElse(
    is16,
    [],
    () => {
      const k0 = key[0].get();
      const k1 = key[1].get();
      const k2 = key[2].get();
      const k3 = key[3].get();
      expandedKey[0].set(k0);
      expandedKey[1].set(k1);
      expandedKey[2].set(k2);
      expandedKey[3].set(k3);
      f.doN1([k0, k1, k2, k3], u32.const(10), (ri, w0, w1, w2, w3) => {
        const n0 = u32.xor(w0, rotSub(w3, ri));
        const n1 = u32.xor(w1, n0);
        const n2 = u32.xor(w2, n1);
        const n3 = u32.xor(w3, n2);
        const base = u32.shl(u32.add(ri, u32.const(1)), 2);
        expandedKey[base].set(n0);
        expandedKey[u32.add(base, u32.const(1))].set(n1);
        expandedKey[u32.add(base, u32.const(2))].set(n2);
        expandedKey[u32.add(base, u32.const(3))].set(n3);
        return [n0, n1, n2, n3];
      });
    },
    () => {
      f.ifElse(
        is24,
        [],
        () => {
          const k0 = key[0].get();
          const k1 = key[1].get();
          const k2 = key[2].get();
          const k3 = key[3].get();
          const k4 = key[4].get();
          const k5 = key[5].get();
          expandedKey[0].set(k0);
          expandedKey[1].set(k1);
          expandedKey[2].set(k2);
          expandedKey[3].set(k3);
          expandedKey[4].set(k4);
          expandedKey[5].set(k5);
          const [w0, w1, w2, w3, _w4, w5] = f.doN1(
            [k0, k1, k2, k3, k4, k5],
            u32.const(7),
            (ri, w0, w1, w2, w3, w4, w5) => {
              const n0 = u32.xor(w0, rotSub(w5, ri));
              const n1 = u32.xor(w1, n0);
              const n2 = u32.xor(w2, n1);
              const n3 = u32.xor(w3, n2);
              const n4 = u32.xor(w4, n3);
              const n5 = u32.xor(w5, n4);
              const base = u32.mul(u32.add(ri, u32.const(1)), u32.const(6));
              expandedKey[base].set(n0);
              expandedKey[u32.add(base, u32.const(1))].set(n1);
              expandedKey[u32.add(base, u32.const(2))].set(n2);
              expandedKey[u32.add(base, u32.const(3))].set(n3);
              expandedKey[u32.add(base, u32.const(4))].set(n4);
              expandedKey[u32.add(base, u32.const(5))].set(n5);
              return [n0, n1, n2, n3, n4, n5];
            }
          );
          const f0 = u32.xor(w0, rotSub(w5, u32.const(7)));
          const f1 = u32.xor(w1, f0);
          const f2 = u32.xor(w2, f1);
          const f3 = u32.xor(w3, f2);
          expandedKey[48].set(f0);
          expandedKey[49].set(f1);
          expandedKey[50].set(f2);
          expandedKey[51].set(f3);
        },
        () => {
          const k0 = key[0].get();
          const k1 = key[1].get();
          const k2 = key[2].get();
          const k3 = key[3].get();
          const k4 = key[4].get();
          const k5 = key[5].get();
          const k6 = key[6].get();
          const k7 = key[7].get();
          expandedKey[0].set(k0);
          expandedKey[1].set(k1);
          expandedKey[2].set(k2);
          expandedKey[3].set(k3);
          expandedKey[4].set(k4);
          expandedKey[5].set(k5);
          expandedKey[6].set(k6);
          expandedKey[7].set(k7);
          const [w0, w1, w2, w3, _w4, _w5, _w6, w7] = f.doN1(
            [k0, k1, k2, k3, k4, k5, k6, k7],
            u32.const(6),
            (ri, w0, w1, w2, w3, w4, w5, w6, w7) => {
              const n0 = u32.xor(w0, rotSub(w7, ri));
              const n1 = u32.xor(w1, n0);
              const n2 = u32.xor(w2, n1);
              const n3 = u32.xor(w3, n2);
              const n4 = u32.xor(w4, subWord(u32, sbox, n3));
              const n5 = u32.xor(w5, n4);
              const n6 = u32.xor(w6, n5);
              const n7 = u32.xor(w7, n6);
              const base = u32.shl(u32.add(ri, u32.const(1)), 3);
              expandedKey[base].set(n0);
              expandedKey[u32.add(base, u32.const(1))].set(n1);
              expandedKey[u32.add(base, u32.const(2))].set(n2);
              expandedKey[u32.add(base, u32.const(3))].set(n3);
              expandedKey[u32.add(base, u32.const(4))].set(n4);
              expandedKey[u32.add(base, u32.const(5))].set(n5);
              expandedKey[u32.add(base, u32.const(6))].set(n6);
              expandedKey[u32.add(base, u32.const(7))].set(n7);
              return [n0, n1, n2, n3, n4, n5, n6, n7];
            }
          );
          const f0 = u32.xor(w0, rotSub(w7, u32.const(6)));
          const f1 = u32.xor(w1, f0);
          const f2 = u32.xor(w2, f1);
          const f3 = u32.xor(w3, f2);
          expandedKey[56].set(f0);
          expandedKey[57].set(f1);
          expandedKey[58].set(f2);
          expandedKey[59].set(f3);
        }
      );
    }
  );
  return [Nk, Nkf];
};

// Forward SHIFTROWS source-column order by output column c: row r comes from input column
// (c + r) mod 4, so each lane lists the four source columns for rows 0..3.
const AES_ORDERS_ENC = [
  [0, 1, 2, 3],
  [1, 2, 3, 0],
  [2, 3, 0, 1],
  [3, 0, 1, 2],
];

// Inverse SHIFTROWS source-column order by output column c: row r comes from input column
// (c - r) mod 4, so each lane lists the four source columns for rows 0..3.
const AES_ORDERS_DEC = [
  [0, 3, 2, 1],
  [1, 0, 3, 2],
  [2, 1, 0, 3],
  [3, 2, 1, 0],
];

export const aesKeyInitEnc = (
  f: AesScope,
  keyLen: Val<'u32'>,
  keyMem: MemU32,
  _tmp: MemU32,
  expandedKey: MemU32,
  rounds: MemU32Scalar
) =>
  // Forward KEYEXPANSION always uses the encrypt S-box plus Rcon powers, even when callers later
  // derive decrypt-side data from the resulting schedule.
  aesExpandKey(
    f,
    keyLen,
    keyMem,
    expandedKey,
    f.memory.constants.encrypt.sbox,
    f.memory.constants.xPowers,
    rounds
  );

type RoundFn = (s0: Val<'u32'>, s1: Val<'u32'>, s2: Val<'u32'>, s3: Val<'u32'>) => Val<'u32'>;

export const aesWithBlock = (
  f: AesScope,
  dir: AesDir,
  roundsVal: Val<'u32'>,
  expKey: MemU32,
  cb: (processBlock: (in4: Val<'u32'>[]) => Val<'u32'>[]) => void,
  unroll = true
) => {
  const { u32 } = f.types;
  const constants = f.memory.constants;
  const enc = constants.encrypt;
  const dec = constants.decrypt;
  const dirc = dir === 'encrypt' ? enc : dec;
  const orders = dir === 'encrypt' ? AES_ORDERS_ENC : AES_ORDERS_DEC;
  const roundFn: RoundFn = (s0, s1, s2, s3) => {
    // Fused main-round transform: laneRound(...) has already picked the row-shifted source words,
    // and T0..T3 supply the combined S-box + MixColumns/InvMixColumns contribution for one lane.
    return u32.xor(
      u32.xor(
        dirc.T0[u32.and(s0, u32.const(0xff))].get(),
        dirc.T1[u32.and(u32.shr(s1, 8), u32.const(0xff))].get()
      ),
      u32.xor(
        dirc.T2[u32.and(u32.shr(s2, 16), u32.const(0xff))].get(),
        dirc.T3[u32.shr(s3, 24)].get()
      )
    );
  };
  // Final AES round: laneFinal(...) already applied ShiftRows/InvShiftRows, so only
  // SBOX/INVSBOX remains here and AddRoundKey happens later in processBlock(...).
  const finalFn: RoundFn = (s0, s1, s2, s3) => applySbox(u32, dirc.sbox, s0, s1, s2, s3);
  const LANES = [0, 1, 2, 3] as const;
  const laneRound = (a: Val<'u32'>[], lane: (typeof LANES)[number]) => {
    const o = orders[lane]!;
    return roundFn(a[o[0]]!, a[o[1]]!, a[o[2]]!, a[o[3]]!);
  };
  const laneFinal = (a: Val<'u32'>[], lane: (typeof LANES)[number]) => {
    const o = orders[lane]!;
    return finalFn(a[o[0]]!, a[o[1]]!, a[o[2]]!, a[o[3]]!);
  };

  if (!unroll) {
    // Compact loop form for one-block init/tag/KW helpers to keep code size minimal.
    const processBlock = (in4: Val<'u32'>[]): Val<'u32'>[] => {
      const s00 = u32.xor(in4[0]!, expKey[0].get());
      const s01 = u32.xor(in4[1]!, expKey[1].get());
      const s02 = u32.xor(in4[2]!, expKey[2].get());
      const s03 = u32.xor(in4[3]!, expKey[3].get());
      const main = u32.sub(roundsVal, u32.const(1));
      const res = f.doN1([s00, s01, s02, s03], main, (i, s0, s1, s2, s3) => {
        const base = u32.shl(u32.add(i, u32.const(1)), 2);
        const a = [s0, s1, s2, s3];
        return LANES.map((lane) =>
          u32.xor(expKey[u32.add(base, u32.const(lane))].get(), laneRound(a, lane))
        ) as unknown as [Val<'u32'>, Val<'u32'>, Val<'u32'>, Val<'u32'>];
      });
      const baseKey = u32.shl(roundsVal, 2);
      return LANES.map((lane) =>
        u32.xor(expKey[u32.add(baseKey, u32.const(lane))].get(), laneFinal(res, lane))
      ) as unknown as [Val<'u32'>, Val<'u32'>, Val<'u32'>, Val<'u32'>];
    };
    cb(processBlock);
    return;
  }

  // Prefix-guarded unrolled AES core (AES-128/192/256 in one flat 14-round body, zero round loop).
  const k0 = expKey[0].get();
  const k1 = expKey[1].get();
  const k2 = expKey[2].get();
  const k3 = expKey[3].get();
  const gt10 = u32.gt(roundsVal, u32.const(10));
  const gt12 = u32.gt(roundsVal, u32.const(12));
  const o = u32.add(u32.shl(u32.sub(roundsVal, u32.const(10)), 2), u32.const(8));
  const mKeys = Array.from({ length: 36 }, (_, i) => expKey[u32.add(o, u32.const(i))].get());
  const stepConst = (a: Val<'u32'>[], base: number): Val<'u32'>[] =>
    LANES.map((lane) => u32.xor(expKey[base + lane].get(), laneRound(a, lane)));
  const stepM = (a: Val<'u32'>[], off: number): Val<'u32'>[] =>
    LANES.map((lane) => u32.xor(mKeys[off + lane]!, laneRound(a, lane)));

  const processBlock = (in4: Val<'u32'>[]): Val<'u32'>[] => {
    const s = [
      u32.xor(in4[0]!, k0),
      u32.xor(in4[1]!, k1),
      u32.xor(in4[2]!, k2),
      u32.xor(in4[3]!, k3),
    ];
    let t = stepConst(s, 4);
    t = f.ifElse(gt10, t, (...cur) => {
      const r2 = stepConst(cur, 8);
      const r3 = stepConst(r2, 12);
      return f.ifElse(gt12, r3, (...cur2) => {
        const r4 = stepConst(cur2, 16);
        return stepConst(r4, 20);
      });
    });
    for (let off = 0; off < 32; off += 4) t = stepM(t, off);
    return LANES.map((lane) => u32.xor(mKeys[32 + lane]!, laneFinal(t, lane)));
  };
  cb(processBlock);
};

// Universal CTR batch kernel with 256-block Round-1/2 counter caching:
// skips 27 of 32 T-table lookups across Rounds 1 & 2 while upper 15 counter bytes stay constant.
const aesCtrBatchFn = <
  Name extends string,
  F extends FnRegistry,
  M extends Segs & {
    state: StructSpec<{
      rounds: ScalarSpec<'u32'>;
      expandedKey: ArraySpec<ScalarSpec<'u32'>, readonly [number]>;
    }>;
    constants: typeof aesConsts;
    buffer: ArraySpec<ScalarSpec<'u32'>, readonly [number, 4]>;
  },
>(
  mod: Module<M, F>,
  name: Name,
  ctrMode: 'be128' | 'be32' | 'le32',
  initCtr: (f: Scope<M, F>, batchPos: Val<'u32'>, perBatch: Val<'u32'>) => Val<'u32'>[]
) => {
  const innerName = `_${name}` as `_${Name}`;
  // Wrap in an internal fn so batchFn(lanes: 1) doesn't emit a dead len%1 duplicate body under SIMD.
  return mod
    .fn(
      innerName,
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, perBatch, blocks, bufOff) => {
        const { u32 } = f.types;
        const base = u32.mul(batchPos, perBatch);
        const bufBase = u32.add(bufOff, base);
        const remTotal = u32.sub(blocks, base);
        const iters = u32.select(u32.lt(remTotal, perBatch), remTotal, perBatch);
        const roundsVal = f.memory.state.rounds.get();
        const expKey = f.memory.state.expandedKey;
        const enc = f.memory.constants.encrypt;
        const buffer = f.memory.buffer;
        const isLE = ctrMode === 'le32';
        const advanceCtr = (c: Val<'u32'>[], step: Val<'u32'>): Val<'u32'>[] => {
          if (ctrMode === 'be128') return incCounter(f, true).inplace(c, step);
          if (ctrMode === 'be32')
            return [c[0]!, c[1]!, c[2]!, incCounter(f, true).inplace([c[3]!], step)[0]!];
          return [u32.add(c[0]!, step), c[1]!, c[2]!, c[3]!];
        };
        const ctr0 = initCtr(f as any, batchPos, perBatch);

        const gt10 = u32.gt(roundsVal, u32.const(10));
        const gt12 = u32.gt(roundsVal, u32.const(12));
        // Tail rounds start at word offset 12 (AES-128), 20 (AES-192), or 28 (AES-256).
        const o = u32.add(u32.shl(u32.sub(roundsVal, u32.const(10)), 2), u32.const(12));
        const LANES = [0, 1, 2, 3] as const;
        const roundFn = (s0: Val<'u32'>, s1: Val<'u32'>, s2: Val<'u32'>, s3: Val<'u32'>) =>
          u32.xor(
            u32.xor(
              enc.T0[u32.and(s0, u32.const(0xff))].get(),
              enc.T1[u32.and(u32.shr(s1, 8), u32.const(0xff))].get()
            ),
            u32.xor(
              enc.T2[u32.and(u32.shr(s2, 16), u32.const(0xff))].get(),
              enc.T3[u32.shr(s3, 24)].get()
            )
          );
        const encRoundConst = (a: Val<'u32'>[], baseIdx: number): Val<'u32'>[] =>
          LANES.map((lane) => {
            const ord = AES_ORDERS_ENC[lane]!;
            return u32.xor(
              expKey[baseIdx + lane].get(),
              roundFn(a[ord[0]]!, a[ord[1]]!, a[ord[2]]!, a[ord[3]]!)
            );
          });
        const encRoundVec = (a: Val<'u32'>[], keys: Val<'u32'>[]): Val<'u32'>[] =>
          LANES.map((lane) => {
            const ord = AES_ORDERS_ENC[lane]!;
            return u32.xor(keys[lane]!, roundFn(a[ord[0]]!, a[ord[1]]!, a[ord[2]]!, a[ord[3]]!));
          });

        // Short-input cutoff (<= 2 blocks / 32B): use compact rolled AES loop to skip R1/R2 setup & avoid duplicating 14 unrolled rounds.
        f.ifElse(
          u32.le(iters, u32.const(2)),
          [],
          () => {
            aesWithBlock(
              f,
              'encrypt',
              roundsVal,
              expKey,
              (processBlock) => {
                f.doN1(ctr0, iters, (i, c0, c1, c2, c3) => {
                  const ks = processBlock([c0, c1, c2, c3]);
                  const b = buffer[u32.add(bufBase, i)];
                  const bv = b.get();
                  b.set(LANES.map((lane) => u32.xor(bv[lane]!, ks[lane]!)));
                  return advanceCtr([c0, c1, c2, c3], u32.const(1));
                });
              },
              false
            );
          },
          () => {
            const k0 = expKey[0].get();
            const k1 = expKey[1].get();
            const k2 = expKey[2].get();
            const k3 = expKey[3].get();
            const k4 = expKey[4].get();
            const k5 = expKey[5].get();
            const k6 = expKey[6].get();
            const k7 = expKey[7].get();
            const k8 = expKey[8].get();
            const k9 = expKey[9].get();
            const k10 = expKey[10].get();
            const k11 = expKey[11].get();
            const mKeys = Array.from({ length: 32 }, (_, i) =>
              expKey[u32.add(o, u32.const(i))].get()
            );
            const finishXor = (cur: Val<'u32'>[], pos: Val<'u32'>, finalKeys: Val<'u32'>[]) => {
              const b = buffer[pos];
              const bv = b.get();
              b.set(
                LANES.map((lane) => {
                  const ord = AES_ORDERS_ENC[lane]!;
                  const ks = u32.xor(
                    finalKeys[lane]!,
                    applySbox(u32, enc.sbox, cur[ord[0]]!, cur[ord[1]]!, cur[ord[2]]!, cur[ord[3]]!)
                  );
                  return u32.xor(bv[lane]!, ks);
                })
              );
            };
            // 2-block interleaved unrolled core: saturates load ports (ARM64 3-load / x86)
            // and halves round-key pressure while hiding L1D T-table load latency.
            const finishBulk2 = (
              sA: Val<'u32'>[],
              sB: Val<'u32'>[],
              posA: Val<'u32'>,
              posB: Val<'u32'>
            ) => {
              const cur8 = f.ifElse(gt10, [...sA, ...sB], (...st) => {
                const a3 = encRoundConst(st.slice(0, 4), 12);
                const b3 = encRoundConst(st.slice(4, 8), 12);
                const a4 = encRoundConst(a3, 16);
                const b4 = encRoundConst(b3, 16);
                return f.ifElse(gt12, [...a4, ...b4], (...st2) => {
                  const a5 = encRoundConst(st2.slice(0, 4), 20);
                  const b5 = encRoundConst(st2.slice(4, 8), 20);
                  return [...encRoundConst(a5, 24), ...encRoundConst(b5, 24)];
                });
              });
              let curA = cur8.slice(0, 4);
              let curB = cur8.slice(4, 8);
              for (let off = 0; off < 28; off += 4) {
                const ks = mKeys.slice(off, off + 4);
                curA = encRoundVec(curA, ks);
                curB = encRoundVec(curB, ks);
              }
              const fk = mKeys.slice(28, 32);
              finishXor(curA, posA, fk);
              finishXor(curB, posB, fk);
            };
            const finishTail = (s: Val<'u32'>[], pos: Val<'u32'>) => {
              const mainLeft = u32.sub(roundsVal, u32.const(3));
              const cur = f.doN1([s[0]!, s[1]!, s[2]!, s[3]!], mainLeft, (ri, a0, a1, a2, a3) => {
                const base = u32.shl(u32.add(ri, u32.const(3)), 2);
                const a = [a0, a1, a2, a3];
                return LANES.map((lane) => {
                  const ord = AES_ORDERS_ENC[lane]!;
                  return u32.xor(
                    expKey[u32.add(base, u32.const(lane))].get(),
                    roundFn(a[ord[0]]!, a[ord[1]]!, a[ord[2]]!, a[ord[3]]!)
                  );
                }) as unknown as [Val<'u32'>, Val<'u32'>, Val<'u32'>, Val<'u32'>];
              });
              const fBase = u32.shl(roundsVal, 2);
              const fk = LANES.map((lane) => expKey[u32.add(fBase, u32.const(lane))].get());
              finishXor(cur, pos, fk);
            };
            const kb = isLE ? u32.and(k0, u32.const(0xff)) : u32.shr(k3, 24);
            f.forLoop(
              [u32.const(0), ctr0[0]!, ctr0[1]!, ctr0[2]!, ctr0[3]!],
              (done) => u32.lt(done, iters),
              (done, c0, c1, c2, c3) => [done, c0, c1, c2, c3],
              (done, c0, c1, c2, c3) => {
                const lo0 = isLE ? u32.and(c0, u32.const(0xff)) : u32.shr(c3, 24);
                const chunk = u32.min(u32.sub(iters, done), u32.sub(u32.const(256), lo0));
                const x0 = u32.xor(c0, k0);
                const x1 = u32.xor(c1, k1);
                const x2 = u32.xor(c2, k2);
                const x3 = u32.xor(c3, k3);
                const r1_t0_base = isLE
                  ? u32.xor(
                      enc.T1[u32.and(u32.shr(x1, 8), u32.const(0xff))].get(),
                      enc.T2[u32.and(u32.shr(x2, 16), u32.const(0xff))].get(),
                      enc.T3[u32.shr(x3, 24)].get(),
                      k4
                    )
                  : u32.xor(
                      enc.T0[u32.and(x0, u32.const(0xff))].get(),
                      enc.T1[u32.and(u32.shr(x1, 8), u32.const(0xff))].get(),
                      enc.T2[u32.and(u32.shr(x2, 16), u32.const(0xff))].get(),
                      k4
                    );
                const t1i = u32.xor(roundFn(x1, x2, x3, x0), k5);
                const t2i = u32.xor(roundFn(x2, x3, x0, x1), k6);
                const t3i = u32.xor(roundFn(x3, x0, x1, x2), k7);
                const u0_base = u32.xor(
                  enc.T1[u32.and(u32.shr(t1i, 8), u32.const(0xff))].get(),
                  enc.T2[u32.and(u32.shr(t2i, 16), u32.const(0xff))].get(),
                  enc.T3[u32.shr(t3i, 24)].get(),
                  k8
                );
                const u1_base = u32.xor(
                  enc.T0[u32.and(t1i, u32.const(0xff))].get(),
                  enc.T1[u32.and(u32.shr(t2i, 8), u32.const(0xff))].get(),
                  enc.T2[u32.and(u32.shr(t3i, 16), u32.const(0xff))].get(),
                  k9
                );
                const u2_base = u32.xor(
                  enc.T0[u32.and(t2i, u32.const(0xff))].get(),
                  enc.T1[u32.and(u32.shr(t3i, 8), u32.const(0xff))].get(),
                  enc.T3[u32.shr(t1i, 24)].get(),
                  k10
                );
                const u3_base = u32.xor(
                  enc.T0[u32.and(t3i, u32.const(0xff))].get(),
                  enc.T2[u32.and(u32.shr(t1i, 16), u32.const(0xff))].get(),
                  enc.T3[u32.shr(t2i, 24)].get(),
                  k11
                );
                const r2State = (curLo: Val<'u32'>): Val<'u32'>[] => {
                  const idx = u32.xor(curLo, kb);
                  const rt0 = u32.xor(r1_t0_base, isLE ? enc.T0[idx].get() : enc.T3[idx].get());
                  return [
                    u32.xor(u0_base, enc.T0[u32.and(rt0, u32.const(0xff))].get()),
                    u32.xor(u1_base, enc.T3[u32.shr(rt0, 24)].get()),
                    u32.xor(u2_base, enc.T2[u32.and(u32.shr(rt0, 16), u32.const(0xff))].get()),
                    u32.xor(u3_base, enc.T1[u32.and(u32.shr(rt0, 8), u32.const(0xff))].get()),
                  ];
                };
                const chunkBase = u32.add(bufBase, done);
                const pairs = u32.shr(chunk, 1);
                const [tailLo] = f.doN([lo0], pairs, (pi, curLo) => {
                  const j = u32.shl(pi, 1);
                  const posA = u32.add(chunkBase, j);
                  finishBulk2(
                    r2State(curLo),
                    r2State(u32.add(curLo, u32.const(1))),
                    posA,
                    u32.add(posA, u32.const(1))
                  );
                  return [u32.add(curLo, u32.const(2))];
                });
                f.ifElse(u32.ne(u32.and(chunk, u32.const(1)), u32.const(0)), [], () => {
                  finishTail(r2State(tailLo), u32.add(chunkBase, u32.shl(pairs, 1)));
                });
                const nextCtr = advanceCtr([c0, c1, c2, c3], chunk);
                return [u32.add(done, chunk), nextCtr[0]!, nextCtr[1]!, nextCtr[2]!, nextCtr[3]!];
              }
            );
          }
        );
      }
    )
    .batchFn(
      name,
      { lanes: 1, perThread: MIN_PER_THREAD, split: true },
      ['u32', 'u32'],
      (f, _lanes, batchPos, perBatch, blocks, bufOff) => {
        (f.functions as any)[innerName].call(batchPos, perBatch, blocks, bufOff);
      }
    );
};

export const aesInitTables = (f: AesScope) => {
  const constants = f.memory.constants;
  const { u32 } = f.types;
  f.ifElse(u32.eq(constants.inited.get(), u32.const(0)), [], () => {
    const sbox = constants.encrypt.sbox.as8('u8');
    const inv = constants.decrypt.sbox.as8('u8');
    const xp = constants.xPowers.as8('u8');
    // Scratch: use bytes over an output table to avoid allocating a dedicated 256-byte array.
    // Important: use runtime loops (f.doN) for 256*256 to avoid codegen blowups.
    const t = constants.encrypt.T0.as8('u8'); // length 1024 bytes, but we use only [0..255]
    // Generate the AES S-box, inverse S-box, Rcon powers, and both T-table families at runtime
    // so all derived constants stay tied to the same field arithmetic and affine-transform logic.

    const mul2 = (x: Val<'u32'>) => {
      const hi = u32.and(u32.shr(x, 7), u32.const(1));
      // AES reduction polynomial 0x11b, stored as the low-byte reduction constant after the shift.
      const red = u32.mul(hi, u32.const(0x1b));
      return u32.and(u32.xor(u32.shl(x, 1), red), u32.const(0xff));
    };
    const mulConst = (x: Val<'u32'>, c: number) => {
      let res = u32.const(0);
      let a = x;
      for (let bit = 0; bit < 8; bit++) {
        if (c & (1 << bit)) res = u32.xor(res, a);
        a = mul2(a);
      }
      return res;
    };
    // Build exp table t[0..255].
    f.doN1([u32.const(1)], u32.const(256), (i: Val<'u32'>, x: Val<'u32'>) => {
      t[i].set(u32.castTo('u8', x));
      return [u32.xor(x, mul2(x))];
    });

    // Build sbox using the parent algorithm.
    // AES affine-transform xor constant.
    sbox[0].set(u32.castTo('u8', u32.const(0x63)));
    f.doN([], u32.const(255), (i: Val<'u32'>) => {
      const ti = u32.fromN('u8', t[i].get());
      let y = u32.fromN('u8', t[u32.sub(u32.const(255), i)].get());
      y = u32.or(y, u32.shl(y, 8));
      const a = u32.xor(
        u32.xor(u32.xor(u32.xor(y, u32.shr(y, 4)), u32.shr(y, 5)), u32.shr(y, 6)),
        u32.shr(y, 7)
      );
      const v = u32.and(u32.xor(a, u32.const(0x63)), u32.const(0xff));
      sbox[ti].set(u32.castTo('u8', v));
      return [];
    });

    // invSbox.
    f.doN([], u32.const(256), (i: Val<'u32'>) => {
      inv[i].set(u32.castTo('u8', u32.const(0)));
      return [];
    });
    f.doN([], u32.const(256), (i: Val<'u32'>) => {
      const b = u32.fromN('u8', sbox[i].get());
      inv[b].set(u32.castTo('u8', i));
      return [];
    });

    // xPowers.
    f.doN1([u32.const(1)], u32.const(16), (i: Val<'u32'>, x: Val<'u32'>) => {
      xp[i].set(u32.castTo('u8', x));
      return [mul2(x)];
    });

    // Small tables (enc/dec).
    f.doN([], u32.const(256), (i: Val<'u32'>) => {
      const se = u32.fromN('u8', sbox[i].get());
      const sd = u32.fromN('u8', inv[i].get());
      const e2 = mulConst(se, 2);
      const e3 = mulConst(se, 3);
      const d9 = mulConst(sd, 9);
      const d11 = mulConst(sd, 11);
      const d13 = mulConst(sd, 13);
      const d14 = mulConst(sd, 14);
      constants.encrypt.T0[i].set(
        u32.or(u32.shl(e3, 24), u32.or(u32.shl(se, 16), u32.or(u32.shl(se, 8), e2)))
      );
      constants.decrypt.T0[i].set(
        u32.or(u32.shl(d11, 24), u32.or(u32.shl(d13, 16), u32.or(u32.shl(d9, 8), d14)))
      );
      return [];
    });
    f.doN([], u32.const(256), (i: Val<'u32'>) => {
      const e0 = constants.encrypt.T0[i].get();
      const e1 = u32.rotl(e0, 8);
      const e2 = u32.rotl(e1, 8);
      constants.encrypt.T1[i].set(e1);
      constants.encrypt.T2[i].set(e2);
      constants.encrypt.T3[i].set(u32.rotl(e2, 8));
      const d0 = constants.decrypt.T0[i].get();
      const d1 = u32.rotl(d0, 8);
      const d2 = u32.rotl(d1, 8);
      constants.decrypt.T1[i].set(d1);
      constants.decrypt.T2[i].set(d2);
      constants.decrypt.T3[i].set(u32.rotl(d2, 8));
      return [];
    });

    constants.inited.set(u32.const(1));
  });
};

// Swap one 32-bit word between local/native word packing and spec-defined big-endian octet order.
export const bswap32 = (u32: GetOps<'u32'>, x: Val<'u32'>) =>
  u32.or(
    u32.or(u32.shl(u32.and(x, u32.const(0xff)), 24), u32.shl(u32.and(x, u32.const(0xff00)), 8)),
    u32.or(u32.shr(u32.and(x, u32.const(0xff0000)), 8), u32.shr(x, 24))
  );

// Generic counter increment helpers.
//
// - Counters are represented as `u32` limbs.
// - Carry propagates across all limbs provided.
// - `isBE` selects which end is least significant:
//   - `true`: least significant limb is last (big-endian limb order).
//   - `false`: least significant limb is first (little-endian limb order).
//
// Intended usage:
// - In threads/batch kernels: derive per-block counters in locals (use `inplace`) and never
//   touch shared state.
// - After batching: update the stored counter once (use `memory`).
export const incCounter = (f: Pick<Scope, 'types' | 'block' | 'brIf'>, isBE = false) => ({
  inplace: (limbs: Val<'u32'>[], inc: Val<'u32'>): Val<'u32'>[] => {
    const { u32 } = f.types;
    // Hot-path for one-word counters: GCM/GCTR uses a big-endian inc32 word, while
    // AES-GCM-SIV uses a little-endian low word with the same modulo-2^32 wrap.
    // Keep this straight-line to avoid injecting a `block + brIf` structure into every iteration.
    if (limbs.length === 1) {
      const a0 = limbs[0]!;
      if (isBE) {
        const curBE = bswap32(u32, a0);
        const sumBE = u32.add(curBE, inc);
        return [bswap32(u32, sumBE)];
      }
      return [u32.add(a0, inc)];
    }
    if (isBE) {
      // `limbs` are in native/AES word packing.
      // For BE counter semantics, we do arithmetic in the BE-byte
      // domain via bswap, then bswap back.
      return f
        .block([inc, ...limbs], (carry, ...a) => {
          for (let i = 0; i < a.length; i++) {
            const idx = a.length - 1 - i;
            const curLE = a[idx];
            const curBE = bswap32(u32, curLE);
            const sumBE = u32.add(curBE, carry);
            a[idx] = bswap32(u32, sumBE);
            carry = u32.and(u32.lt(sumBE, curBE), u32.const(1));
            f.brIf(0, u32.eq(carry, u32.const(0)), carry, ...a);
          }
          return [carry, ...a];
        })
        .slice(1) as Val<'u32'>[];
    }
    return f
      .block([inc, ...limbs], (carry, ...a) => {
        for (let i = 0; i < a.length; i++) {
          const idx = isBE ? a.length - 1 - i : i;
          const cur = a[idx];
          const sum = u32.add(cur, carry);
          a[idx] = sum;
          carry = u32.and(u32.lt(sum, cur), u32.const(1));
          f.brIf(0, u32.eq(carry, u32.const(0)), carry, ...a);
        }
        return [carry, ...a];
      })
      .slice(1) as Val<'u32'>[];
  },
  memory: (
    limbs: MemorySurface<{ limbs: ArraySpec<ScalarSpec<'u32'>, readonly [number]> }>['limbs'],
    inc: Val<'u32'>
  ) => {
    // Add a 32-bit value into the counter's byte representation.
    // Carry propagation still early-exits when possible.
    //
    // This is used for the single post-batch state update, which is thread-safe,
    // and also for JS per-block updates.
    const { u32 } = f.types;
    const b = limbs.as8('u8');
    const n = limbs.length * 4;
    f.block([inc], (carry) => {
      for (let i = 0; i < n; i++) {
        const idx = isBE ? n - 1 - i : i;
        const bi = u32.fromN('u8', b[u32.const(idx)].get());
        const sum = u32.add(bi, u32.and(carry, u32.const(0xff)));
        b[u32.const(idx)].set(u32.castTo('u8', sum));
        carry = u32.add(u32.shr(carry, 8), u32.shr(sum, 8));
        f.brIf(0, u32.eq(carry, u32.const(0)), carry);
      }
      return [carry];
    });
  },
});

// CMAC subkey doubling in GF(2^128): K1 = dbl(L), K2 = dbl(K1).
export const cmacDbl = (f: Pick<Scope, 'types' | 'doN1'>, src: MemU32) => {
  const { u32 } = f.types;
  const sb = src.as8('u8');
  let carry = u32.const(0);
  [carry] = f.doN1([carry], u32.const(16), (i: Val<'u32'>, carry: Val<'u32'>) => {
    const idx = u32.sub(u32.const(15), i);
    const v = u32.and(u32.fromN('u8', sb[idx].get()), u32.const(0xff));
    const n = u32.and(u32.or(u32.shl(v, 1), carry), u32.const(0xff));
    sb[idx].set(u32.castTo('u8', n));
    return [u32.shr(v, 7)];
  });
  const mask = u32.sub(u32.const(0), carry);
  sb[15].set(
    u32.castTo('u8', u32.xor(u32.fromN('u8', sb[15].get()), u32.and(mask, u32.const(0x87))))
  );
};

export const cmacXor = (
  u32: GetOps<'u32'>,
  bv: Val<'u32'>[],
  iv: Val<'u32'>[],
  k1: Val<'u32'>[],
  k2: Val<'u32'>[],
  useK: Val<'u32'>,
  useK2: Val<'u32'>
) =>
  bv.map((x, i) => {
    // CMAC last-block combiner: optionally xor K1/K2 into the message block first,
    // then xor the chaining value before the single AES block call.
    const kb = u32.select(useK2, k2[i], k1[i]);
    const withK = u32.xor(x, kb);
    const v = u32.select(useK, withK, x);
    return u32.xor(v, iv[i]);
  });

export const cmacSubkeysInit = (
  f: AesScope,
  len: Val<'u32'>,
  st: {
    key: MemU32;
    tmp: MemU32;
    expandedKey: MemU32;
    rounds: MemU32Scalar;
    k1: MemU32;
    k2: MemU32;
    iv: MemU32;
  }
) => {
  const { u32 } = f.types;
  aesInitTables(f);
  aesKeyInitEnc(f, len, st.key, st.tmp, st.expandedKey, st.rounds);
  aesWithBlock(
    f,
    'encrypt',
    st.rounds.get(),
    st.expandedKey,
    (processBlock) => {
      // Reuse k1 as the RFC 4493 `L = AES_K(0^128)` scratch, then clone the derived K1
      // into k2 so the second doubling step can produce K2 without another AES block call.
      st.k1.set(processBlock([u32.const(0), u32.const(0), u32.const(0), u32.const(0)]));
    },
    false
  );
  cmacDbl(f, st.k1);
  st.k2.set(st.k1.get());
  cmacDbl(f, st.k2);
  st.iv.set([u32.const(0), u32.const(0), u32.const(0), u32.const(0)]);
};

export const genCmac = (_type: TypeName, _opts: {}) =>
  new Module('cmac')
    .batchMem(
      'state',
      struct({
        state: array('u32', {}, 4),
        key: array('u32', {}, KEY_LEN_MAX),
        expandedKey: array('u32', {}, EXPANDED_KEY_MAX),
        tmp: array('u32', {}, EXPANDED_KEY_MAX),
        k1: array('u32', {}, 4),
        k2: array('u32', {}, 4),
        iv: array('u32', {}, 4),
        rounds: 'u32',
        tag: array('u32', {}, 4),
      })
    )
    .mem('constants', aesConsts)
    .mem('buffer', array('u32', {}, AES_BLOCKS, 4))
    .fn(
      'reset',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, maxWritten, blockLen, maxBlocks) => {
        const { u32 } = f.types;
        const perBlock = u32.div(blockLen, u32.const(4));
        f.memory.state.range(batchPos, batchLen).as8('u8').zero();
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, perBlock);
        f.doN([], batchLen, (cnt: Val<'u32'>) => {
          buffer[u32.add(batchPos, cnt)].as8('u8').range(0, maxWritten).fill(0);
          return [];
        });
      }
    )
    .fn(
      'padding',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, batchPos, take, maxBlocks, left, _blockLen, _suffix) => {
        const { u32 } = f.types;
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 4)[batchPos].as8('u8');
        const isEmpty = u32.eq(take, u32.const(0));
        const hasLeft = u32.ne(left, u32.const(0));
        f.ifElse(isEmpty, [], () => {
          buffer[0].set(u32.castTo('u8', u32.const(0x80)));
          buffer.range(u32.const(1), u32.const(AES_BLOCK_LEN)).fill(0);
        });
        f.ifElse(hasLeft, [], () => {
          const off = take;
          buffer[off].set(u32.castTo('u8', u32.const(0x80)));
          for (let i = 1; i < AES_BLOCK_LEN; i++) {
            const ok = u32.lt(u32.const(i), left);
            const idx = u32.add(off, u32.const(i));
            const cur = u32.fromN('u8', buffer[idx].get());
            buffer[idx].set(u32.castTo('u8', u32.select(ok, u32.const(0), cur)));
          }
        });
        return u32.select(isEmpty, u32.const(1), u32.const(0));
      }
    )
    .fn('macInit', ['u32', 'u32'], 'void', (f, batchPos, len) => {
      const { u32 } = f.types;
      const st = f.memory.state[batchPos];
      cmacSubkeysInit(f, len, st);
      st.state.set([u32.const(0), u32.const(0), u32.const(0), u32.const(0)]);
    })
    .fn(
      'processBlocks',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, blocks, maxBlocks, _blockLen, isLast, left, padBlocks, _bufOff) => {
        const { u32 } = f.types;
        f.doN([], batchLen, (cnt: Val<'u32'>) => {
          const cur = u32.add(batchPos, cnt);
          const st = f.memory.state[cur];
          const { k1, k2, iv } = st;
          const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 4)[cur];
          const lastIdx = u32.sub(blocks, u32.const(1));
          const roundsVal = st.rounds.get();
          const expKey = st.expandedKey;
          aesWithBlock(f, 'encrypt', roundsVal, expKey, (processBlock) => {
            const ivVal = f.doN1(iv.get(), blocks, (chunkPos: Val<'u32'>, ...ivv: Val<'u32'>[]) => {
              const isFinal = u32.and(isLast, u32.eq(chunkPos, lastIdx));
              // Empty-input CMAC still uses K2: `padBlocks != 0` marks the synthetic padded block
              // even when `left == 0`, matching RFC 4493's `n := 1; flag := false` path.
              const hasLeft = u32.or(u32.ne(left, u32.const(0)), u32.ne(padBlocks, u32.const(0)));
              const useK2 = u32.and(isFinal, hasLeft);
              const useK = isFinal;
              const b = buffer[chunkPos];
              const bv = readMSG(f, b);
              return processBlock(cmacXor(u32, bv, ivv, k1.get(), k2.get(), useK, useK2));
            });
            iv.set(ivVal);
            st.state.set(ivVal);
          });
          return [];
        });
      }
    )
    .fn(
      'processOutBlocks',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, batchPos, batchLen, blocks, maxBlocks, _outBlockLen, _isLast) => {
        const { u32 } = f.types;
        const buffer = f.memory.buffer.reshape(batchPos, maxBlocks, 4);
        f.doN([], batchLen, (cnt: Val<'u32'>) => {
          const cur = u32.add(batchPos, cnt);
          const iv = f.memory.state[cur].iv;
          const rows = buffer[cur];
          f.doN([], blocks, (chunkPos) => {
            rows[chunkPos].set(iv.get());
            return [];
          });
          return [];
        });
      }
    );

// Shared batchFn calling convention (new core API):
// - If threads are available (`f.flags.threads`), shard:
//   `batchLen=ceil(blocks/perBatch)`, `perBatch=MIN_PER_THREAD`
// - Otherwise (js/wasm without threads), call sequentially:
//   `batchLen=1`, `perBatch=blocks`
// - Kernels must compute `base=batchPos*perBatch` and clamp
//   `iters=min(perBatch, blocks-base)` so there is a single call site
//   without trailing calls/branches that duplicate AES call sites.
export const callBatch = (
  f: Pick<Scope, 'types' | 'flags' | 'ifElse'>,
  blocks: Val<'u32'>,
  call: (batchPos: Val<'u32'>, batchLen: Val<'u32'>, perBatch: Val<'u32'>) => void
) => {
  const { u32 } = f.types;
  f.ifElse(u32.ne(blocks, u32.const(0)), [], () => {
    if (!f.flags.threads) return call(u32.const(0), u32.const(1), blocks);
    const perBatch = u32.const(MIN_PER_THREAD);
    call(u32.const(0), u32.div(u32.add(blocks, u32.const(MIN_PER_THREAD - 1)), perBatch), perBatch);
  });
};

export const genAesEcb = (_type: TypeName, _opts: {}) =>
  new Module('aes_ecb')
    .mem(
      'state',
      struct({
        key: array('u32', {}, 8),
        expandedKey: array('u32', {}, EXPANDED_KEY_MAX),
        tmp: array('u32', {}, EXPANDED_KEY_MAX),
        rounds: 'u32',
      })
    )
    .mem('constants', aesConsts)
    .mem('buffer', array('u32', {}, AES_BLOCKS, 4))
    .use(PCKS7())
    .use(aesInitKeys({ withDecrypt: true }))
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8('u8').zero();
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .use((mod) =>
      aesBatchFn<'processBlocksEnc', typeof mod.functions, typeof mod.memory, []>(
        mod,
        'processBlocksEnc',
        'encrypt',
        (_f, _batchPos, _perBatch) => [],
        (f, z, processBlock, pos) => {
          const b = f.memory.buffer[pos];
          b.set(processBlock(b.get()));
          return z;
        }
      )
    )
    .use((mod) =>
      aesBatchFn<'processBlocksDec', typeof mod.functions, typeof mod.memory, []>(
        mod,
        'processBlocksDec',
        'decrypt',
        (_f, _batchPos, _perBatch) => [],
        (f, z, processBlock, pos) => {
          const b = f.memory.buffer[pos];
          b.set(processBlock(b.get()));
          return z;
        }
      )
    )
    .fn('encryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      const { u32 } = f.types;
      callBatch(f, blocks, (batchPos, batchLen, perBatch) => {
        f.functions.processBlocksEnc.call(batchPos, batchLen, perBatch, blocks, u32.const(0));
      });
    })
    .fn('decryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      const { u32 } = f.types;
      callBatch(f, blocks, (batchPos, batchLen, perBatch) => {
        f.functions.processBlocksDec.call(batchPos, batchLen, perBatch, blocks, u32.const(0));
      });
    })
    .fn('encryptBlocksStart', ['u32', 'u32'], 'u32', (f, bufOff, blocks) => {
      const { u32 } = f.types;
      const chunks = u32.div(
        u32.add(blocks, u32.const(MIN_PER_THREAD - 1)),
        u32.const(MIN_PER_THREAD)
      );
      if (!f.flags.threads) {
        f.functions.processBlocksEnc.call(
          u32.const(0),
          chunks,
          u32.const(MIN_PER_THREAD),
          blocks,
          bufOff
        );
        return u32.const(0);
      }
      const [mask] = (f.functions as any).processBlocksEnc_start.call(
        u32.const(0),
        chunks,
        u32.const(MIN_PER_THREAD),
        blocks,
        bufOff
      );
      return mask;
    })
    .fn(
      'encryptBlocksJoin',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, mask, _bufOff, _blocks, _isLast, _left) => {
        if (f.flags.threads) (f.functions as any)._worker_join.call(mask);
      }
    )
    .fn('decryptBlocksStart', ['u32', 'u32'], 'u32', (f, bufOff, blocks) => {
      const { u32 } = f.types;
      const chunks = u32.div(
        u32.add(blocks, u32.const(MIN_PER_THREAD - 1)),
        u32.const(MIN_PER_THREAD)
      );
      if (!f.flags.threads) {
        f.functions.processBlocksDec.call(
          u32.const(0),
          chunks,
          u32.const(MIN_PER_THREAD),
          blocks,
          bufOff
        );
        return u32.const(0);
      }
      const [mask] = (f.functions as any).processBlocksDec_start.call(
        u32.const(0),
        chunks,
        u32.const(MIN_PER_THREAD),
        blocks,
        bufOff
      );
      return mask;
    })
    .fn(
      'decryptBlocksJoin',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, mask, _bufOff, _blocks, _isLast, _left) => {
        if (f.flags.threads) (f.functions as any)._worker_join.call(mask);
      }
    );

export const genAesCbc = (_type: TypeName, _opts: {}) =>
  new Module('aes_cbc')
    .mem(
      'state',
      struct({
        key: array('u32', {}, KEY_LEN_MAX),
        expandedKey: array('u32', {}, EXPANDED_KEY_MAX),
        tmp: array('u32', {}, EXPANDED_KEY_MAX),
        rounds: 'u32',
        iv: array('u32', {}, 4),
      })
    )
    .mem('constants', aesConsts)
    .mem('buffer', array('u32', {}, AES_BLOCKS, 4))
    .use(PCKS7())
    .use(aesInitKeys({ withDecrypt: true }))
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8('u8').zero();
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .fn('encryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      const { u32 } = f.types;
      const roundsVal = f.memory.state.rounds.get();
      const expKey = f.memory.state.expandedKey;
      aesWithBlock(f, 'encrypt', roundsVal, expKey, (processBlock) => {
        const ivOut = f.doN(
          f.memory.state.iv.get(),
          blocks,
          (bi: Val<'u32'>, ...iv: Val<'u32'>[]) => {
            const b = f.memory.buffer[bi];
            const m = b.get();
            const out = processBlock(m.map((x, j) => u32.xor(x, iv[j]!)));
            b.set(out);
            return out;
          }
        );
        f.memory.state.iv.set(ivOut);
      });
    })
    .fn('decryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      const { u32 } = f.types;
      const roundsVal = f.memory.state.rounds.get();
      const expKey = f.memory.state.expandedKey;
      aesWithBlock(f, 'decrypt', roundsVal, expKey, (processBlock) => {
        const ivOut = f.doN(
          f.memory.state.iv.get(),
          blocks,
          (bi: Val<'u32'>, ...iv: Val<'u32'>[]) => {
            const b = f.memory.buffer[bi];
            const c = b.get();
            const out = processBlock(c);
            b.set(out.map((x, j) => u32.xor(x, iv[j]!)));
            return c;
          }
        );
        f.memory.state.iv.set(ivOut);
      });
    });

export const genAesCfb = (_type: TypeName, _opts: {}) =>
  new Module('aes_cfb')
    .mem(
      'state',
      struct({
        key: array('u32', {}, KEY_LEN_MAX),
        expandedKey: array('u32', {}, EXPANDED_KEY_MAX),
        tmp: array('u32', {}, EXPANDED_KEY_MAX),
        rounds: 'u32',
        iv: array('u32', {}, 4),
      })
    )
    .mem('constants', aesConsts)
    .mem('buffer', array('u32', {}, AES_BLOCKS, 4))
    .use(aesInitKeys({ withDecrypt: false }))
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8('u8').zero();
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .fn('encryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      const { u32 } = f.types;
      const roundsVal = f.memory.state.rounds.get();
      const expKey = f.memory.state.expandedKey;
      aesWithBlock(f, 'encrypt', roundsVal, expKey, (processBlock) => {
        const ivOut = f.doN(
          f.memory.state.iv.get(),
          blocks,
          (bi: Val<'u32'>, ...iv: Val<'u32'>[]) => {
            const b = f.memory.buffer[bi];
            const m = b.get();
            const stream = processBlock(iv);
            const out = m.map((x, j) => u32.xor(x, stream[j]!));
            b.set(out);
            return out;
          }
        );
        f.memory.state.iv.set(ivOut);
      });
    })
    .fn('decryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      const { u32 } = f.types;
      const roundsVal = f.memory.state.rounds.get();
      const expKey = f.memory.state.expandedKey;
      aesWithBlock(f, 'encrypt', roundsVal, expKey, (processBlock) => {
        const ivOut = f.doN(
          f.memory.state.iv.get(),
          blocks,
          (bi: Val<'u32'>, ...iv: Val<'u32'>[]) => {
            const b = f.memory.buffer[bi];
            const c = b.get();
            const stream = processBlock(iv);
            b.set(c.map((x, j) => u32.xor(x, stream[j]!)));
            return c;
          }
        );
        f.memory.state.iv.set(ivOut);
      });
    });

export const genAesOfb = (_type: TypeName, _opts: {}) =>
  new Module('aes_ofb')
    .mem(
      'state',
      struct({
        key: array('u32', {}, KEY_LEN_MAX),
        expandedKey: array('u32', {}, EXPANDED_KEY_MAX),
        tmp: array('u32', {}, EXPANDED_KEY_MAX),
        rounds: 'u32',
        iv: array('u32', {}, 4),
      })
    )
    .mem('constants', aesConsts)
    .mem('buffer', array('u32', {}, AES_BLOCKS, 4))
    .use(aesInitKeys({ withDecrypt: false }))
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8('u8').zero();
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .fn('encryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      const { u32 } = f.types;
      const roundsVal = f.memory.state.rounds.get();
      const expKey = f.memory.state.expandedKey;
      aesWithBlock(f, 'encrypt', roundsVal, expKey, (processBlock) => {
        const ivOut = f.doN(
          f.memory.state.iv.get(),
          blocks,
          (bi: Val<'u32'>, ...iv: Val<'u32'>[]) => {
            const b = f.memory.buffer[bi];
            const m = b.get();
            const stream = processBlock(iv);
            b.set(m.map((x, j) => u32.xor(x, stream[j]!)));
            return stream;
          }
        );
        f.memory.state.iv.set(ivOut);
      });
    })
    .fn('decryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      f.functions.encryptBlocks.call(blocks, isLast, left);
    });

export const genAesCtr = (_type: TypeName, _opts: {}) => {
  return new Module('aes_ctr')
    .mem(
      'state',
      struct({
        key: array('u32', {}, KEY_LEN_MAX),
        expandedKey: array('u32', {}, EXPANDED_KEY_MAX),
        tmp: array('u32', {}, EXPANDED_KEY_MAX),
        rounds: 'u32',
        nonce: array('u32', {}, 4),
      })
    )
    .mem('constants', aesConsts)
    .mem('buffer', array('u32', {}, AES_BLOCKS, 4))
    .use(aesInitKeys({ withDecrypt: false }))
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8('u8').zero();
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .use((mod) =>
      aesCtrBatchFn<'processBlocks', typeof mod.functions, typeof mod.memory>(
        mod,
        'processBlocks',
        'be128',
        (f, batchPos, perBatch) => {
          const { u32 } = f.types;
          const base = u32.mul(batchPos, perBatch);
          return incCounter(f, true).inplace(f.memory.state.nonce.get(), base);
        }
      )
    )
    .fn('encryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      const { u32 } = f.types;
      callBatch(f, blocks, (batchPos, batchLen, perBatch) => {
        f.functions.processBlocks.call(batchPos, batchLen, perBatch, blocks, u32.const(0));
      });
      incCounter(f, true).memory(f.memory.state.nonce, blocks);
    })
    .fn('decryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      f.functions.encryptBlocks.call(blocks, isLast, left);
    })
    .fn('encryptBlocksStart', ['u32', 'u32'], 'u32', (f, bufOff, blocks) => {
      const { u32 } = f.types;
      const chunks = u32.div(
        u32.add(blocks, u32.const(MIN_PER_THREAD - 1)),
        u32.const(MIN_PER_THREAD)
      );
      if (!f.flags.threads) {
        f.functions.processBlocks.call(
          u32.const(0),
          chunks,
          u32.const(MIN_PER_THREAD),
          blocks,
          bufOff
        );
        return u32.const(0);
      }
      const [mask] = (f.functions as any).processBlocks_start.call(
        u32.const(0),
        chunks,
        u32.const(MIN_PER_THREAD),
        blocks,
        bufOff
      );
      return mask;
    })
    .fn(
      'encryptBlocksJoin',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, mask, _bufOff, blocks, _isLast, _left) => {
        if (f.flags.threads) (f.functions as any)._worker_join.call(mask);
        incCounter(f, true).memory(f.memory.state.nonce, blocks);
      }
    )
    .fn('decryptBlocksStart', ['u32', 'u32'], 'u32', (f, bufOff, blocks) => {
      return f.functions.encryptBlocksStart.call(bufOff, blocks)[0];
    })
    .fn(
      'decryptBlocksJoin',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, mask, bufOff, blocks, isLast, left) => {
        f.functions.encryptBlocksJoin.call(mask, bufOff, blocks, isLast, left);
      }
    );
};

export const genAesGcm = (_type: TypeName, _opts: {}) => {
  return new Module('aes_gcm')
    .mem(
      'state',
      struct({
        key: array('u32', {}, KEY_LEN_MAX),
        expandedKey: array('u32', {}, EXPANDED_KEY_MAX),
        tmp: array('u32', {}, EXPANDED_KEY_MAX),
        nonce: array('u32', {}, 4),
        rounds: 'u32',
        aadLen: 'u64',
        dataLen: 'u64',
        tagMask: array('u32', {}, 4),
        tag: array('u32', {}, 4),
        ghash: ghashState(),
      })
    )
    .mem('ghashTable', ghashTableSpec())
    .mem('constants', aesConsts)
    .mem('buffer', array('u32', {}, AES_BLOCKS, 4))
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8('u8').zero();
      ghashResetTable(f, f.memory.ghashTable.mode, f.memory.ghashTable.data);
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .fn('padLast', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32 } = f.types;
      f.ifElse(u32.and(isLast, u32.ne(left, u32.const(0))), [], () => {
        const buf8 = f.memory.buffer.as8('u8');
        const start = u32.sub(u32.mul(blocks, u32.const(AES_BLOCK_LEN)), left);
        buf8.range(start, u32.add(start, left)).fill(0);
      });
    })
    .use(ghashParallelOps('ghash', AES_BLOCKS))
    .fn('ghashBlocks', ['u32'], 'void', (f, blocks) => {
      const { u32 } = f.types;
      f.functions._ghashBlocks.call(u32.const(0), blocks);
    })
    .fn('gcmInitJ0', [], 'void', (f) => {
      const { u32 } = f.types;
      const roundsVal = f.memory.state.rounds.get();
      const expKey = f.memory.state.expandedKey;
      aesWithBlock(
        f,
        'encrypt',
        roundsVal,
        expKey,
        (processBlock) => {
          f.memory.state.tagMask.set(processBlock(f.memory.state.nonce.get()));
        },
        false
      );
      incCounter(f, true).memory(f.memory.state.nonce.range(3, 1), u32.const(1));
    })
    .use((mod) =>
      aesCtrBatchFn<'processBlocks', typeof mod.functions, typeof mod.memory>(
        mod,
        'processBlocks',
        'be32',
        (f, batchPos, perBatch) => {
          const { u32 } = f.types;
          const n = f.memory.state.nonce.get();
          const base = u32.mul(batchPos, perBatch);
          const ctr3 = incCounter(f, true).inplace([n[3]!], base)[0]!;
          return [n[0]!, n[1]!, n[2]!, ctr3];
        }
      )
    )
    .fn('aadInit', [], 'void', (f) => {
      const { u32x4 } = f.types;
      f.memory.state.ghash.y.set(u32x4.const(0));
    })
    .fn('aadBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, _isLast, _left) => {
      f.functions.ghashBlocks.call(blocks);
    })
    .fn(
      'encryptInit',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, len, nonceLen, _nonceBitsLo, _nonceBitsHi, aadLo, aadHi) => {
        const { u32, u64 } = f.types;
        aesInitTables(f);
        aesKeyInitEnc(
          f,
          len,
          f.memory.state.key,
          f.memory.state.tmp,
          f.memory.state.expandedKey,
          f.memory.state.rounds
        );
        {
          const roundsVal = f.memory.state.rounds.get();
          const expKey = f.memory.state.expandedKey;
          aesWithBlock(
            f,
            'encrypt',
            roundsVal,
            expKey,
            (processBlock) => {
              f.memory.state.ghash.h.set(
                processBlock([u32.const(0), u32.const(0), u32.const(0), u32.const(0)])
              );
            },
            false
          );
        }
        // Table is built lazily on first ghashBlocks call (512B 4-bit Shoup vs 16KB Quarter-M8).
        ghashResetTable(f, f.memory.ghashTable.mode, f.memory.ghashTable.data);
        f.memory.state.aadLen.set(u64.fromN('u32', [aadLo, aadHi]));
        f.memory.state.dataLen.set(u64.const(0));
        f.memory.state.tagMask.as8('u8').zero();
        f.memory.state.tag.as8('u8').zero();
        f.ifElse(u32.eq(nonceLen, u32.const(12)), [], () => {
          const nonce = f.memory.state.nonce.as8('u8');
          nonce[15].set(u32.castTo('u8', u32.const(1)));
          f.functions.gcmInitJ0.call();
        });
      }
    )
    .fn('nonceFinish', ['u32', 'u32'], 'void', (f, nonceBitsLo, nonceBitsHi) => {
      const { u32, u64, u32x4 } = f.types;
      const nonceBits = u64.fromN('u32', [nonceBitsLo, nonceBitsHi]);
      {
        const buf8 = f.memory.buffer.as8('u8');
        buf8[0].write('u64', u64.const(0));
        buf8[8].write('u64', u64.swapEndianness(nonceBits));
      }
      f.functions.ghashBlocks.call(u32.const(1));
      const yOut = ghashOutVec(f, f.memory.state.ghash.y.get(), 'ghash');
      f.memory.state.nonce.set([
        u32x4.extractLane(yOut, 0),
        u32x4.extractLane(yOut, 1),
        u32x4.extractLane(yOut, 2),
        u32x4.extractLane(yOut, 3),
      ]);
      f.memory.state.ghash.y.set(u32x4.const(0));
      f.functions.gcmInitJ0.call();
    })
    .fn(
      'decryptInit',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, len, nonceLen, nonceBitsLo, nonceBitsHi, aadLo, aadHi) => {
        f.functions.encryptInit.call(len, nonceLen, nonceBitsLo, nonceBitsHi, aadLo, aadHi);
      }
    )
    .fn('encryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32, u64 } = f.types;
      const bytes = u32.sub(u32.mul(blocks, u32.const(AES_BLOCK_LEN)), left);
      f.memory.state.dataLen.set(u64.add(f.memory.state.dataLen.get(), u64.fromN('u32', bytes)));
      callBatch(f, blocks, (batchPos, batchLen, perBatch) => {
        f.functions.processBlocks.call(batchPos, batchLen, perBatch, blocks, u32.const(0));
      });
      incCounter(f, true).memory(f.memory.state.nonce.range(3, 1), blocks);
      f.functions.padLast.call(blocks, isLast, left);
      f.functions.ghashBlocks.call(blocks);
    })
    .fn('encryptBlocksStart', ['u32', 'u32'], 'u32', (f, bufOff, blocks) => {
      const { u32 } = f.types;
      const chunks = u32.div(
        u32.add(blocks, u32.const(MIN_PER_THREAD - 1)),
        u32.const(MIN_PER_THREAD)
      );
      if (!f.flags.threads) {
        f.functions.processBlocks.call(
          u32.const(0),
          chunks,
          u32.const(MIN_PER_THREAD),
          blocks,
          bufOff
        );
        return u32.const(0);
      }
      const [mask] = (f.functions as any).processBlocks_start.call(
        u32.const(0),
        chunks,
        u32.const(MIN_PER_THREAD),
        blocks,
        bufOff
      );
      return mask;
    })
    .fn(
      'encryptBlocksJoin',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, mask, bufOff, blocks, isLast, left) => {
        const { u32, u64 } = f.types;
        if (f.flags.threads) (f.functions as any)._worker_join.call(mask);
        const bytes = u32.sub(u32.mul(blocks, u32.const(AES_BLOCK_LEN)), left);
        f.memory.state.dataLen.set(u64.add(f.memory.state.dataLen.get(), u64.fromN('u32', bytes)));
        incCounter(f, true).memory(f.memory.state.nonce.range(3, 1), blocks);
        f.ifElse(u32.and(isLast, u32.ne(left, u32.const(0))), [], () => {
          const buf8 = f.memory.buffer.as8('u8');
          const start = u32.sub(u32.mul(u32.add(bufOff, blocks), u32.const(AES_BLOCK_LEN)), left);
          buf8.range(start, u32.add(start, left)).fill(0);
        });
        f.functions._ghashBlocks.call(bufOff, blocks);
      }
    )
    .fn('decryptBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32, u64 } = f.types;
      const bytes = u32.sub(u32.mul(blocks, u32.const(AES_BLOCK_LEN)), left);
      f.memory.state.dataLen.set(u64.add(f.memory.state.dataLen.get(), u64.fromN('u32', bytes)));
      f.functions.padLast.call(blocks, isLast, left);
      f.functions.ghashBlocks.call(blocks);
      callBatch(f, blocks, (batchPos, batchLen, perBatch) => {
        f.functions.processBlocks.call(batchPos, batchLen, perBatch, blocks, u32.const(0));
      });
      incCounter(f, true).memory(f.memory.state.nonce.range(3, 1), blocks);
    })
    .fn('tagFinish', [], 'void', (f) => {
      const { u32, u64, u32x4 } = f.types;
      const aadBits = u64.mul(f.memory.state.aadLen.get(), u64.const(8));
      const dataBits = u64.mul(f.memory.state.dataLen.get(), u64.const(8));
      {
        const buf8 = f.memory.buffer.as8('u8');
        buf8[0].write('u64', u64.swapEndianness(aadBits));
        buf8[8].write('u64', u64.swapEndianness(dataBits));
      }
      f.functions.ghashBlocks.call(u32.const(1));
      const yOut = ghashOutVec(f, f.memory.state.ghash.y.get(), 'ghash');
      const mask = f.memory.state.tagMask.get();
      f.memory.state.tag.set([
        u32.xor(u32x4.extractLane(yOut, 0), mask[0]!),
        u32.xor(u32x4.extractLane(yOut, 1), mask[1]!),
        u32.xor(u32x4.extractLane(yOut, 2), mask[2]!),
        u32.xor(u32x4.extractLane(yOut, 3), mask[3]!),
      ]);
    });
};

export const genAesGcmSiv = (_type: TypeName, _opts: {}) => {
  return new Module('aes_gcmsiv')
    .mem(
      'state',
      struct({
        key: array('u32', {}, KEY_LEN_MAX),
        encKey: array('u32', {}, KEY_LEN_MAX),
        expandedKey: array('u32', {}, EXPANDED_KEY_MAX),
        tmp: array('u32', {}, EXPANDED_KEY_MAX),
        rounds: 'u32',
        nonce: array('u32', {}, 4),
        ctr: array('u32', {}, 4),
        aadLen: 'u64',
        dataLen: 'u64',
        tag: array('u32', {}, 4),
        ctrReady: 'u32',
        ghash: ghashState(),
      })
    )
    .mem('ghashTable', ghashTableSpec())
    .mem('constants', aesConsts)
    .mem('buffer', array('u32', {}, AES_BLOCKS, 4))
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8('u8').zero();
      ghashResetTable(f, f.memory.ghashTable.mode, f.memory.ghashTable.data);
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .use(ghashParallelOps('polyval', AES_BLOCKS))
    .fn('polyBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32 } = f.types;
      f.ifElse(u32.and(isLast, u32.ne(left, u32.const(0))), [], () => {
        const buf8 = f.memory.buffer.as8('u8');
        const start = u32.sub(u32.mul(blocks, u32.const(AES_BLOCK_LEN)), left);
        buf8.range(start, u32.add(start, left)).fill(0);
      });
      f.functions._ghashBlocks.call(u32.const(0), blocks);
    })
    .fn(
      '_aesEnc1',
      ['u32', 'u32', 'u32', 'u32'],
      ['u32', 'u32', 'u32', 'u32'],
      (f, a0, a1, a2, a3) => {
        let out!: Val<'u32'>[];
        aesWithBlock(
          f,
          'encrypt',
          f.memory.state.rounds.get(),
          f.memory.state.expandedKey,
          (processBlock) => {
            out = processBlock([a0, a1, a2, a3]);
          },
          false
        );
        return out;
      }
    )
    .fn('encryptInit', ['u32', 'u32', 'u32'], 'void', (f, len, aadLo, aadHi) => {
      const { u32, u64, u32x4 } = f.types;
      const key = f.memory.state.key;
      const encKey = f.memory.state.encKey;
      const roundsState = f.memory.state.rounds;
      const nonce = f.memory.state.nonce.get();

      aesInitTables(f);
      aesKeyInitEnc(f, len, key, f.memory.state.tmp, f.memory.state.expandedKey, roundsState);

      // RFC 8452 §4 derives the per-nonce auth key first and then the CTR key
      // from consecutive little-endian counters, keeping only the first 8 bytes
      // of each AES block.
      const auth = f.memory.state.ghash.h;
      for (let i = 0; i < KEY_LEN_MAX; i++) encKey[i].set(u32.const(0));
      f.doN([], 2, (i) => {
        const out = f.functions._aesEnc1.call(i, nonce[0]!, nonce[1]!, nonce[2]!);
        const base = u32.shl(i, 1);
        auth[base].set(out[0]!);
        auth[u32.add(base, u32.const(1))].set(out[1]!);
        return [];
      });
      const is16 = u32.eq(len, u32.const(16));
      const is24 = u32.eq(len, u32.const(24));
      const Nk = u32.select(is16, u32.const(4), u32.select(is24, u32.const(6), u32.const(8)));
      const pairs = u32.shr(Nk, 1);
      f.doN([], pairs, (i) => {
        const ctr = u32.add(u32.const(2), i);
        const out = f.functions._aesEnc1.call(ctr, nonce[0]!, nonce[1]!, nonce[2]!);
        const base = u32.shl(i, 1);
        encKey[base].set(out[0]!);
        encKey[u32.add(base, u32.const(1))].set(out[1]!);
        return [];
      });

      f.memory.state.aadLen.set(u64.fromN('u32', [aadLo, aadHi]));
      f.memory.state.dataLen.set(u64.const(0));
      f.memory.state.tag.as8('u8').zero();
      f.memory.state.ctr.as8('u8').zero();
      f.memory.state.ctrReady.set(u32.const(0));
      f.memory.state.ghash.y.set(u32x4.const(0));
      // POLYVAL H transformation happens inside ghashFillTables on lazy first polyBlocks call.
      ghashResetTable(f, f.memory.ghashTable.mode, f.memory.ghashTable.data);

      aesKeyInitEnc(f, len, encKey, f.memory.state.tmp, f.memory.state.expandedKey, roundsState);
    })
    .fn('decryptInit', ['u32', 'u32', 'u32'], 'void', (f, len, aadLo, aadHi) => {
      f.functions.encryptInit.call(len, aadLo, aadHi);
    })
    .use((mod) =>
      aesCtrBatchFn<'processBlocks', typeof mod.functions, typeof mod.memory>(
        mod,
        'processBlocks',
        'le32',
        (f, batchPos, perBatch) => {
          const { u32 } = f.types;
          const ctr = f.memory.state.ctr.get();
          const base = u32.mul(batchPos, perBatch);
          return [u32.add(ctr[0]!, base), ctr[1]!, ctr[2]!, ctr[3]!];
        }
      )
    )
    .fn('aadBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      f.functions.polyBlocks.call(blocks, isLast, left);
    })
    .fn('macBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32, u64 } = f.types;
      const bytes = u32.sub(u32.mul(blocks, u32.const(AES_BLOCK_LEN)), left);
      f.memory.state.dataLen.set(u64.add(f.memory.state.dataLen.get(), u64.fromN('u32', bytes)));
      f.functions.polyBlocks.call(blocks, isLast, left);
    })
    .fn('tagInit', [], 'void', (f) => {
      const { u32 } = f.types;
      const ctr = f.memory.state.ctr;
      f.ifElse(u32.eq(f.memory.state.ctrReady.get(), u32.const(0)), [], () => {
        f.memory.state.ctrReady.set(u32.const(1));
        ctr.set(f.memory.state.tag.get());
        const ctr8 = ctr.as8('u8');
        ctr8[15].set(u32.castTo('u8', u32.or(u32.fromN('u8', ctr8[15].get()), u32.const(0x80))));
      });
    })
    .fn('tagFinish', [], 'void', (f) => {
      const { u32, u64, u32x4 } = f.types;
      const aadBits = u64.mul(f.memory.state.aadLen.get(), u64.const(8));
      const dataBits = u64.mul(f.memory.state.dataLen.get(), u64.const(8));
      const buf8 = f.memory.buffer.as8('u8');
      buf8[0].write('u64', aadBits);
      buf8[8].write('u64', dataBits);
      f.functions.polyBlocks.call(u32.const(1), u32.const(1), u32.const(0));

      const tag32 = f.memory.state.tag;
      const yOut = ghashOutVec(f, f.memory.state.ghash.y.get(), 'polyval');
      const nonce = f.memory.state.nonce.get();
      const t0 = u32.xor(u32x4.extractLane(yOut, 0), nonce[0]!);
      const t1 = u32.xor(u32x4.extractLane(yOut, 1), nonce[1]!);
      const t2 = u32.xor(u32x4.extractLane(yOut, 2), nonce[2]!);
      const t3 = u32.and(u32x4.extractLane(yOut, 3), u32.const(0x7fffffff));

      tag32.set(f.functions._aesEnc1.call(t0, t1, t2, t3));

      f.memory.state.ghash.y.set(u32x4.const(0));
    })
    .fn('encryptBlocks', ['u32', 'u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left, round) => {
      const doMac = () => {
        f.functions.macBlocks.call(blocks, isLast, left);
        f.ifElse(isLast, [], () => f.functions.tagFinish.call());
      };
      const doCtr = () => {
        const { u32 } = f.types;
        f.functions.tagInit.call();
        callBatch(f, blocks, (batchPos, batchLen, perBatch) => {
          f.functions.processBlocks.call(batchPos, batchLen, perBatch, blocks, u32.const(0));
        });
        incCounter(f, false).memory(f.memory.state.ctr.range(0, 1), blocks);
      };
      roundBlocks(f, round, 'encrypt', doMac, doCtr);
    })
    .fn('decryptBlocks', ['u32', 'u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left, round) => {
      const doMac = () => {
        f.functions.macBlocks.call(blocks, isLast, left);
        f.ifElse(isLast, [], () => f.functions.tagFinish.call());
      };
      const doCtr = () => {
        const { u32 } = f.types;
        f.functions.tagInit.call();
        callBatch(f, blocks, (batchPos, batchLen, perBatch) => {
          f.functions.processBlocks.call(batchPos, batchLen, perBatch, blocks, u32.const(0));
        });
        incCounter(f, false).memory(f.memory.state.ctr.range(0, 1), blocks);
      };
      roundBlocks(f, round, 'decrypt', doMac, doCtr);
    });
};

const sivBlocks = (
  f: Pick<Scope, 'types' | 'ifElse'> & {
    memory: { buffer: Pick<MemU32, 'as8'> };
  },
  blocks: Val<'u32'>,
  isLast: Val<'u32'>,
  left: Val<'u32'>,
  cb: (
    kind: 'pad' | 'body',
    a0: Val<'u32'>,
    a1: Val<'u32'>,
    a2: Val<'u32'>,
    hasLast: Val<'u32'>
  ) => void
) => {
  const { u32 } = f.types;
  const buffer8 = f.memory.buffer.as8('u8');
  // RFC 5297 §2.4 routes an empty final S2V string through `pad(Sn)`, so normalize
  // it to one synthetic 0x80 || 0^... block and let callers reuse the same last-block path.
  const isEmpty = u32.and(isLast, u32.eq(blocks, u32.const(0)));
  const bcount = u32.select(isEmpty, u32.const(1), blocks);
  const l = u32.select(isEmpty, u32.const(AES_BLOCK_LEN), left);
  f.ifElse(isEmpty, [], () => {
    buffer8[0].set(u32.castTo('u8', u32.const(0x80)));
    buffer8.range(u32.const(1), u32.const(16)).fill(0);
  });
  const lastIdx = u32.sub(bcount, u32.const(1));
  const hasLast = u32.and(isLast, u32.ne(bcount, u32.const(0)));
  f.ifElse(u32.and(isLast, u32.ne(l, u32.const(0))), [], () => {
    const start = u32.sub(u32.mul(bcount, u32.const(AES_BLOCK_LEN)), l);
    cb('pad', start, lastIdx, l, hasLast);
  });
  cb('body', bcount, lastIdx, l, hasLast);
};

export const genAesSiv = (_type: TypeName, _opts: {}) => {
  return new Module('aes_siv')
    .mem(
      'state',
      struct({
        key1: array('u32', {}, KEY_LEN_MAX),
        key: array('u32', {}, KEY_LEN_MAX),
        expandedKey: array('u32', {}, EXPANDED_KEY_MAX),
        expandedKeyCmac: array('u32', {}, EXPANDED_KEY_MAX),
        tmp: array('u32', {}, EXPANDED_KEY_MAX * 2),
        rounds: 'u32',
        k1: array('u32', {}, 4),
        k2: array('u32', {}, 4),
        iv: array('u32', {}, 4),
        d: array('u32', {}, 4),
        tag: array('u32', {}, 4),
        ctr: array('u32', {}, 4),
        ctrReady: 'u32',
      })
    )
    .mem('constants', aesConsts)
    .mem('buffer', array('u32', {}, AES_BLOCKS, 4))
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8('u8').zero();
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .fn(
      '_aesCmacEnc',
      ['u32', 'u32', 'u32', 'u32'],
      ['u32', 'u32', 'u32', 'u32'],
      (f, a0, a1, a2, a3) => {
        let out!: Val<'u32'>[];
        aesWithBlock(
          f,
          'encrypt',
          f.memory.state.rounds.get(),
          f.memory.state.expandedKeyCmac,
          (processBlock) => {
            out = processBlock([a0, a1, a2, a3]);
          },
          true
        );
        return out;
      }
    )
    .fn('encryptInit', ['u32'], 'void', (f, len) => {
      const { u32 } = f.types;
      aesInitTables(f);
      aesKeyInitEnc(
        f,
        len,
        f.memory.state.key1,
        f.memory.state.tmp,
        f.memory.state.expandedKeyCmac,
        f.memory.state.rounds
      );
      f.memory.state.k1.set(
        f.functions._aesCmacEnc.call(u32.const(0), u32.const(0), u32.const(0), u32.const(0))
      );
      cmacDbl(f, f.memory.state.k1);
      f.memory.state.k2.set(f.memory.state.k1.get());
      cmacDbl(f, f.memory.state.k2);
      f.memory.state.iv.set([u32.const(0), u32.const(0), u32.const(0), u32.const(0)]);
      const k1v = f.memory.state.k1.get();
      f.memory.state.d.set(f.functions._aesCmacEnc.call(k1v[0]!, k1v[1]!, k1v[2]!, k1v[3]!));

      aesKeyInitEnc(
        f,
        len,
        f.memory.state.key,
        f.memory.state.tmp,
        f.memory.state.expandedKey,
        f.memory.state.rounds
      );
    })
    .fn('decryptInit', ['u32'], 'void', (f, len) => {
      f.functions.encryptInit.call(len);
    })
    .fn('aadBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32 } = f.types;
      const k1 = f.memory.state.k1;
      const k2 = f.memory.state.k2;
      const buffer = f.memory.buffer;
      sivBlocks(f, blocks, isLast, left, (kind, a0, a1, a2, hasLast) => {
        if (kind === 'pad') {
          const buffer8 = f.memory.buffer.as8('u8');
          buffer8[a0].set(u32.castTo('u8', u32.const(0x80)));
          buffer8.range(u32.add(a0, u32.const(1)), u32.add(a0, a2)).fill(0);
          return;
        }
        const bcount = a0;
        const lastIdx = a1;
        const l = a2;
        f.doN([], bcount, (chunkPos) => {
          const isFinal = u32.and(hasLast, u32.eq(chunkPos, lastIdx));
          const useK2 = u32.and(isFinal, u32.ne(l, u32.const(0)));
          const useK = isFinal;
          const b = buffer[chunkPos];
          const bv = b.get();
          const iv = f.memory.state.iv.get();
          const inp = cmacXor(u32, bv, iv, k1.get(), k2.get(), useK, useK2);
          f.memory.state.iv.set(f.functions._aesCmacEnc.call(inp[0]!, inp[1]!, inp[2]!, inp[3]!));
          return [];
        });
        f.ifElse(isLast, [], () => {
          const d = f.memory.state.d;
          const d8 = d.as8('u8');
          const ivb = f.memory.state.iv.as8('u8');
          cmacDbl(f, d);
          const dv = d8.get();
          const ivv = ivb.get();
          d8.set(
            dv.map((v, i) => u32.castTo('u8', u32.xor(u32.fromN('u8', v), u32.fromN('u8', ivv[i]))))
          );
          f.memory.state.iv.set([u32.const(0), u32.const(0), u32.const(0), u32.const(0)]);
        });
      });
    })
    .fn('macBlocks', ['u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left) => {
      const { u32 } = f.types;
      const k1 = f.memory.state.k1;
      const k2 = f.memory.state.k2;
      const buffer = f.memory.buffer;
      sivBlocks(f, blocks, isLast, left, (kind, a0, a1, a2, hasLast) => {
        if (kind === 'pad') {
          const start = a0;
          const lastIdx = a1;
          const l = a2;
          const blockStart = u32.mul(lastIdx, u32.const(AES_BLOCK_LEN));
          const lastStart = u32.sub(start, u32.const(16));
          const d = f.memory.state.d;
          const d8 = d.as8('u8');
          const tmp = f.memory.state.tmp;
          const tmp8 = tmp.as8('u8');
          const buffer8 = f.memory.buffer.as8('u8');
          const isMulti = u32.ne(u32.add(lastIdx, u32.const(1)), u32.const(1));
          f.ifElse(isMulti, [], () => {
            for (let i = 0; i < 16; i++) {
              const cur = u32.fromN('u8', buffer8[u32.add(lastStart, u32.const(i))].get());
              const dv = u32.fromN('u8', d8[u32.const(i)].get());
              buffer8[u32.add(lastStart, u32.const(i))].set(u32.castTo('u8', u32.xor(cur, dv)));
            }
          });
          buffer8[start].set(u32.castTo('u8', u32.const(0x80)));
          buffer8.range(u32.add(start, u32.const(1)), u32.add(start, l)).fill(0);
          f.ifElse(u32.eq(isMulti, u32.const(0)), [], () => {
            tmp8.range(0, 16).set(d8.get());
            cmacDbl(f, tmp);
            for (let i = 0; i < 16; i++) {
              const cur = u32.fromN('u8', buffer8[u32.add(blockStart, u32.const(i))].get());
              const tv = u32.fromN('u8', tmp8[u32.const(i)].get());
              buffer8[u32.add(blockStart, u32.const(i))].set(u32.castTo('u8', u32.xor(cur, tv)));
            }
          });
          return;
        }
        const bcount = a0;
        const lastIdx = a1;
        const l = a2;
        f.ifElse(u32.and(isLast, u32.eq(l, u32.const(0))), [], () => {
          const dv = f.memory.state.d.get();
          const b = buffer[lastIdx];
          const bv = b.get();
          b.set(bv.map((v, i) => u32.xor(v, dv[i])));
        });
        f.doN([], bcount, (chunkPos) => {
          const isFinal = u32.and(hasLast, u32.eq(chunkPos, lastIdx));
          const useK2 = u32.and(
            isFinal,
            u32.and(u32.ne(l, u32.const(0)), u32.ne(bcount, u32.const(1)))
          );
          const useK = isFinal;
          const b = buffer[chunkPos];
          const bv = b.get();
          const iv = f.memory.state.iv.get();
          const inp = cmacXor(u32, bv, iv, k1.get(), k2.get(), useK, useK2);
          f.memory.state.iv.set(f.functions._aesCmacEnc.call(inp[0]!, inp[1]!, inp[2]!, inp[3]!));
          return [];
        });
        f.memory.state.tag.set(f.memory.state.iv.get());
      });
    })
    .use((mod) =>
      aesCtrBatchFn<'processBlocks', typeof mod.functions, typeof mod.memory>(
        mod,
        'processBlocks',
        'be128',
        (f, batchPos, perBatch) => {
          const { u32 } = f.types;
          const ctr = f.memory.state.ctr.get();
          const base = u32.mul(batchPos, perBatch);
          return incCounter(f, true).inplace(ctr, base);
        }
      )
    )
    .fn('tagInit', [], 'void', (f) => {
      const { u32 } = f.types;
      const ctr = f.memory.state.ctr;
      f.ifElse(u32.eq(f.memory.state.ctrReady.get(), u32.const(0)), [], () => {
        f.memory.state.ctrReady.set(u32.const(1));
        ctr.set(f.memory.state.tag.get());
        const ctr8 = ctr.as8('u8');
        // RFC 5297 §2.6 / §2.7 uses Q = V bitand (1^64 || 0^1 || 1^31 || 0^1 || 1^31),
        // which clears the high bit of bytes 8 and 12 in this byte layout before CTR.
        ctr8[8].set(u32.castTo('u8', u32.and(u32.fromN('u8', ctr8[8].get()), u32.const(0x7f))));
        ctr8[12].set(u32.castTo('u8', u32.and(u32.fromN('u8', ctr8[12].get()), u32.const(0x7f))));
      });
    })
    .fn('encryptBlocks', ['u32', 'u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left, round) => {
      const doMac = () => {
        f.functions.macBlocks.call(blocks, isLast, left);
      };
      const doCtr = () => {
        const { u32 } = f.types;
        f.functions.tagInit.call();
        callBatch(f, blocks, (batchPos, batchLen, perBatch) => {
          f.functions.processBlocks.call(batchPos, batchLen, perBatch, blocks, u32.const(0));
        });
        incCounter(f, true).memory(f.memory.state.ctr, blocks);
      };
      roundBlocks(f, round, 'encrypt', doMac, doCtr);
    })
    .fn('decryptBlocks', ['u32', 'u32', 'u32', 'u32'], 'void', (f, blocks, isLast, left, round) => {
      const doMac = () => {
        f.functions.macBlocks.call(blocks, isLast, left);
      };
      const doCtr = () => {
        const { u32 } = f.types;
        f.functions.tagInit.call();
        callBatch(f, blocks, (batchPos, batchLen, perBatch) => {
          f.functions.processBlocks.call(batchPos, batchLen, perBatch, blocks, u32.const(0));
        });
        incCounter(f, true).memory(f.memory.state.ctr, blocks);
      };
      roundBlocks(f, round, 'decrypt', doMac, doCtr);
    });
};

// RFC 3394 default IV split into u32 words.
const AESKW_WORD = 0xa6a6a6a6;
// RFC 5649 alternative initial value high word.
const AESKWP_WORD = 0xa65959a6;

const wrapState = /* @__PURE__ */ struct({
  key: /* @__PURE__ */ array('u32', {}, KEY_LEN_MAX),
  expandedKey: /* @__PURE__ */ array('u32', {}, EXPANDED_KEY_MAX),
  tmp: /* @__PURE__ */ array('u32', {}, EXPANDED_KEY_MAX),
  rounds: 'u32',
});

const kwBuffer = /* @__PURE__ */ array('u32', {}, AES_BLOCKS, 2);

type AesWrapSegs = {
  state: typeof wrapState;
  constants: typeof aesConsts;
  buffer: typeof kwBuffer;
};

const kwBlocks = (
  f: Pick<Scope, 'types' | 'doN1'> & {
    memory: { buffer: Pick<MemorySurface<AesWrapSegs>['buffer'], number> };
  },
  blocks: Val<'u32'>,
  iters: Val<'u32'>,
  ctr0: Val<'u32'>,
  step: (
    a0: Val<'u32'>,
    a1: Val<'u32'>,
    ctr: Val<'u32'>,
    pos: Val<'u32'>,
    n: Val<'u32'>
  ) => [Val<'u32'>, Val<'u32'>, Val<'u32'>]
) => {
  const { u32 } = f.types;
  const buffer = f.memory.buffer;
  const n = u32.sub(blocks, u32.const(1));

  // Critical: call AES via an internal module function so codegen doesn't inline the AES block into
  // the KW loop body (which makes `toJs/toWasm` extremely slow for this module).
  const a = buffer[0].get();
  const res = f.doN1(
    [a[0], a[1], ctr0, u32.const(0)],
    iters,
    (_t: Val<'u32'>, a0: Val<'u32'>, a1: Val<'u32'>, ctr: Val<'u32'>, pos: Val<'u32'>) => {
      // `a0/a1` are A (64-bit register) in RFC3394 / RFC5649 represented as 2 u32 words.
      const r = step(a0, a1, ctr, pos, n);
      a0 = r[0];
      a1 = r[1];
      ctr = r[2];
      const pos1 = u32.add(pos, u32.const(1));
      pos = u32.select(u32.eq(pos1, n), u32.const(0), pos1);
      return [a0, a1, ctr, pos];
    }
  );
  buffer[0].set([res[0], res[1]]);
};

const genAesKeyWrap = (_type: TypeName, opts: { kwp: boolean }) =>
  new Module(opts.kwp ? 'aes_kwp' : 'aes_kw')
    .mem('state', wrapState)
    .mem('constants', aesConsts)
    .mem('buffer', kwBuffer)
    .use(aesInitKeys({ withDecrypt: true }))
    .fn(
      'aesBlockEnc',
      ['u32', 'u32', 'u32', 'u32'],
      ['u32', 'u32', 'u32', 'u32'],
      (f, a0, a1, b0, b1) => {
        const roundsVal = f.memory.state.rounds.get();
        const expKey = f.memory.state.expandedKey;
        const tmp = f.memory.state.tmp;
        const tmp4 = tmp.range(0, 4);
        aesWithBlock(f, 'encrypt', roundsVal, expKey, (processBlock) => {
          const out = processBlock([a0, a1, b0, b1]);
          tmp4.set(out);
        });
        return tmp4.get();
      }
    )
    .fn(
      'aesBlockDec',
      ['u32', 'u32', 'u32', 'u32'],
      ['u32', 'u32', 'u32', 'u32'],
      (f, a0, a1, b0, b1) => {
        const roundsVal = f.memory.state.rounds.get();
        const expKey = f.memory.state.expandedKey;
        const tmp = f.memory.state.tmp;
        const tmp4 = tmp.range(0, 4);
        aesWithBlock(f, 'decrypt', roundsVal, expKey, (processBlock) => {
          const out = processBlock([a0, a1, b0, b1]);
          tmp4.set(out);
        });
        return tmp4.get();
      }
    )
    .fn('reset', ['u32'], 'void', (f, maxWritten) => {
      f.memory.state.as8('u8').zero();
      f.memory.buffer.as8().range(0, maxWritten).fill(0);
    })
    .fn('addPadding', ['u32', 'u32', 'u32'], 'u32', (f, take, _left, _blockLen) => {
      const { u32 } = f.types;
      const buf32 = f.memory.buffer.as32();
      buf32[0].set(u32.const(opts.kwp ? AESKWP_WORD : AESKW_WORD));
      buf32[1].set(opts.kwp ? bswap32(u32, take) : u32.const(AESKW_WORD));
      return u32.const(0);
    })
    .fn('verifyPadding', ['u32', 'u32'], 'u32', (f, len, blockLen) => {
      const { u32 } = f.types;
      const buf32 = f.memory.buffer.as32();
      const invalid = u32.add(blockLen, u32.const(1));
      const w0 = buf32[0].get();
      const w1 = buf32[1].get();
      if (!opts.kwp) {
        let bad = u32.ne(w0, u32.const(AESKW_WORD));
        bad = u32.or(bad, u32.ne(w1, u32.const(AESKW_WORD)));
        return u32.select(bad, invalid, u32.const(0));
      }
      let bad = u32.ne(w0, u32.const(AESKWP_WORD));
      const mli = bswap32(u32, w1);
      const padded = u32.sub(len, u32.const(8));
      bad = u32.or(bad, u32.gt(mli, padded));
      let pad = u32.sub(padded, mli);
      bad = u32.or(bad, u32.gt(pad, u32.const(7)));
      pad = u32.select(bad, u32.const(0), pad);
      const buf8 = f.memory.buffer.as8('u8');
      let badBytes = u32.const(0);
      for (let i = 0; i < 7; i++) {
        const ok = u32.lt(u32.const(i), pad);
        const idx = u32.select(ok, u32.add(u32.add(u32.const(8), mli), u32.const(i)), u32.const(0));
        const b = u32.fromN('u8', buf8[idx].get());
        badBytes = u32.or(badBytes, u32.and(ok, u32.ne(b, u32.const(0))));
      }
      bad = u32.or(bad, badBytes);
      return u32.select(bad, invalid, pad);
    })
    .fn(
      'encryptBlocks',
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, blocks, _isLast, _left, round) => {
        const { u32 } = f.types;
        const buffer = f.memory.buffer;
        // mkCipher uses 0xffffffff as an internal sentinel for "run the full wrap pass".
        const all = u32.eq(round, u32.const(0xffffffff));
        const n = u32.sub(blocks, u32.const(1));
        const ctr0 = u32.select(all, u32.const(1), round);
        if (opts.kwp) {
          // RFC5649 N=1: fold into the loop by selecting iters=1 and disabling A^=t via a select.
          const isN1 = u32.and(all, u32.eq(blocks, u32.const(2)));
          const iters = u32.select(
            isN1,
            u32.const(1),
            u32.select(all, u32.mul(u32.const(6), n), n)
          );
          kwBlocks(f, blocks, iters, ctr0, (a0, a1, ctr, pos) => {
            const idx = u32.add(pos, u32.const(1));
            const b = buffer[idx];
            const bv = b.get();
            const out = f.functions.aesBlockEnc.call(a0, a1, bv[0], bv[1]);
            b.set([out[2], out[3]]);
            const tw = u32.select(isN1, u32.const(0), bswap32(u32, ctr));
            const ctr1 = u32.select(isN1, ctr, u32.add(ctr, u32.const(1)));
            return [out[0], u32.xor(out[1], tw), ctr1];
          });
          return;
        }
        const iters = u32.select(all, u32.mul(u32.const(6), n), n);
        kwBlocks(f, blocks, iters, ctr0, (a0, a1, ctr, pos) => {
          const idx = u32.add(pos, u32.const(1));
          const b = buffer[idx];
          const bv = b.get();
          const out = f.functions.aesBlockEnc.call(a0, a1, bv[0], bv[1]);
          b.set([out[2], out[3]]);
          return [out[0], u32.xor(out[1], bswap32(u32, ctr)), u32.add(ctr, u32.const(1))];
        });
      }
    )
    .fn(
      'decryptBlocks',
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, blocks, _isLast, _left, round) => {
        const { u32 } = f.types;
        const buffer = f.memory.buffer;
        // mkCipher uses 0xffffffff as an internal sentinel for "run the full unwrap pass".
        const all = u32.eq(round, u32.const(0xffffffff));
        const n = u32.sub(blocks, u32.const(1));
        const ctr0 = u32.select(all, u32.mul(n, u32.const(6)), round);
        if (opts.kwp) {
          const isN1 = u32.and(all, u32.eq(blocks, u32.const(2)));
          const iters = u32.select(
            isN1,
            u32.const(1),
            u32.select(all, u32.mul(u32.const(6), n), n)
          );
          kwBlocks(f, blocks, iters, ctr0, (a0, a1, ctr, pos, n) => {
            const idx = u32.sub(n, pos);
            const b = buffer[idx];
            const bv = b.get();
            const in1 = u32.select(isN1, a1, u32.xor(a1, bswap32(u32, ctr)));
            const out = f.functions.aesBlockDec.call(a0, in1, bv[0], bv[1]);
            b.set([out[2], out[3]]);
            const ctr1 = u32.select(isN1, ctr, u32.sub(ctr, u32.const(1)));
            return [out[0], out[1], ctr1];
          });
          return;
        }
        const iters = u32.select(all, u32.mul(u32.const(6), n), n);
        kwBlocks(f, blocks, iters, ctr0, (a0, a1, ctr, pos, n) => {
          const idx = u32.sub(n, pos);
          const b = buffer[idx];
          const bv = b.get();
          const out = f.functions.aesBlockDec.call(
            a0,
            u32.xor(a1, bswap32(u32, ctr)),
            bv[0],
            bv[1]
          );
          b.set([out[2], out[3]]);
          return [out[0], out[1], u32.sub(ctr, u32.const(1))];
        });
      }
    );

export const genAesKw = (type: TypeName, _opts: {}) => genAesKeyWrap(type, { kwp: false });
export const genAesKwp = (type: TypeName, _opts: {}) => genAesKeyWrap(type, { kwp: true });
