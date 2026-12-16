import bench, { section, subsection } from '@paulmillr/jsbt/benchmark.js';
import { deepStrictEqual as eql } from 'node:assert';
import { init as initSlhThreads } from '../src/slh-dsa-threads.ts';
import * as wasm from '../src/wasm.ts';
import * as wasm_threads from '../src/wasm_threads.ts';
import { WP } from '../src/workers.ts';

function seedBytes(label: string, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let h = wasm.sha256(new TextEncoder().encode(label));
  let off = 0;
  let ctr = 0;
  while (off < len) {
    if (off > 0) {
      const next = new Uint8Array(h.length + 1);
      next.set(h);
      next[h.length] = ++ctr & 0xff;
      h = wasm.sha256(next);
    }
    const take = Math.min(h.length, len - off);
    out.set(h.subarray(0, take), off);
    off += take;
  }
  return out;
}

const SLH_VARIANTS = [
  'slh_dsa_sha2_128f',
  'slh_dsa_shake_128f',
  'slh_dsa_sha2_192f',
  'slh_dsa_shake_192f',
  'slh_dsa_sha2_256f',
  'slh_dsa_shake_256f',
  'slh_dsa_sha2_128s',
  'slh_dsa_shake_128s',
  'slh_dsa_sha2_192s',
  'slh_dsa_shake_192s',
  'slh_dsa_sha2_256s',
  'slh_dsa_shake_256s',
] as const;

async function main() {
  const msg = seedBytes('awasm-pq-msg', 32);

  section('ML-KEM');
  for (const name of ['ml_kem512', 'ml_kem768', 'ml_kem1024'] as const) {
    subsection(name);
    const kem = wasm[name];
    const kgSeed = seedBytes(`${name}-kg`, 64);
    const encSeed = seedBytes(`${name}-enc`, 32);
    const { publicKey, secretKey } = kem.keygen(kgSeed);
    const { cipherText, sharedSecret } = kem.encapsulate(publicKey, encSeed);
    eql(kem.decapsulate(cipherText, secretKey), sharedSecret);
    const prepared = kem.prepare(publicKey);
    try {
      eql(prepared.decapsulate(cipherText, secretKey), sharedSecret);
      await bench('keygen', () => kem.keygen(kgSeed));
      await bench('encapsulate', () => kem.encapsulate(publicKey, encSeed));
      await bench('decapsulate', () => kem.decapsulate(cipherText, secretKey));
      await bench('prepare', () => {
        const p = kem.prepare(publicKey);
        p.clean();
      });
      await bench('encapsulate (prepared)', () => prepared.encapsulate(encSeed));
      await bench('decapsulate (prepared)', () => prepared.decapsulate(cipherText, secretKey));
    } finally {
      prepared.clean();
    }
  }

  section('ML-DSA');
  for (const name of ['ml_dsa44', 'ml_dsa65', 'ml_dsa87'] as const) {
    subsection(name);
    const dsa = wasm[name];
    const kgSeed = seedBytes(`${name}-kg`, 32);
    // Fixed seed & extraEntropy keep rejection sampling deterministic across runs.
    const extraEntropy = seedBytes(`${name}-sign`, 32);
    const { publicKey, secretKey } = dsa.keygen(kgSeed);
    const sig = dsa.sign(msg, secretKey, { extraEntropy });
    eql(dsa.verify(sig, msg, publicKey), true);
    await bench('keygen', () => dsa.keygen(kgSeed));
    await bench('sign', () => dsa.sign(msg, secretKey, { extraEntropy }));
    await bench('verify', () => dsa.verify(sig, msg, publicKey));
  }

  section('Falcon');
  for (const name of ['falcon512', 'falcon512padded', 'falcon1024', 'falcon1024padded'] as const) {
    subsection(name);
    const fal = wasm[name];
    const kgSeed = seedBytes(`${name}-kg`, 48);
    // Fixed seed & extraEntropy keep NTRU keygen and Gaussian signing deterministic across runs.
    const extraEntropy = seedBytes(`${name}-sign`, 48);
    const { publicKey, secretKey } = fal.keygen(kgSeed);
    const sig = fal.sign(msg, secretKey, { extraEntropy });
    eql(fal.verify(sig, msg, publicKey), true);
    await bench('keygen', () => fal.keygen(kgSeed));
    await bench('sign', () => fal.sign(msg, secretKey, { extraEntropy }));
    await bench('verify', () => fal.verify(sig, msg, publicKey));
  }

  section('SLH-DSA (wasm)');
  for (const name of SLH_VARIANTS) {
    subsection(name);
    const slh = wasm[name];
    const kgSeed = seedBytes(`${name}-kg`, slh.lengths.seed!);
    const extraEntropy = seedBytes(`${name}-sign`, slh.lengths.signRand!);
    const { publicKey, secretKey } = slh.keygen(kgSeed);
    const sig = slh.sign(msg, secretKey, { extraEntropy });
    eql(slh.verify(sig, msg, publicKey), true);
    await bench('keygen', () => slh.keygen(kgSeed));
    await bench('sign', () => slh.sign(msg, secretKey, { extraEntropy }));
    await bench('verify', () => slh.verify(sig, msg, publicKey));
  }

  await initSlhThreads();
  section('SLH-DSA (wasm_threads)');
  for (const name of SLH_VARIANTS) {
    subsection(name);
    const slh = wasm_threads[name];
    const kgSeed = seedBytes(`${name}-kg`, slh.lengths.seed!);
    const extraEntropy = seedBytes(`${name}-sign`, slh.lengths.signRand!);
    const { publicKey, secretKey } = slh.keygen(kgSeed);
    const sig = slh.sign(msg, secretKey, { extraEntropy });
    eql(slh.verify(sig, msg, publicKey), true);
    await bench('keygen', () => slh.keygen(kgSeed));
    await bench('sign', () => slh.sign(msg, secretKey, { extraEntropy }));
    await bench('verify', () => slh.verify(sig, msg, publicKey));
  }
}

try {
  await main();
} finally {
  WP.stop();
}
