import './audit-regressions.test.ts';
import './bufoff-contract.test.ts';
import './ciphers/index.ts';
import './hashes/index.ts';
import './output-correctness.test.ts';
import './parallel-boundaries.test.ts';
import './pq.test.ts';
import { startTests } from './platforms.ts';
import './runtime-fast.test.ts';
import './small-chunks-wrap.test.ts';
import './utils.test.ts';
//import './examples.test.ts';

startTests(import.meta.url);
