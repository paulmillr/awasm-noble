import { sharePlatforms, startTests } from '../platforms.ts';

sharePlatforms('hashes');
const { PLATFORMS } = await import('./noble-hashes/test/platform.ts');
const { acvpTests } = await import('./noble-hashes/test/acvp.test.ts');
// does big tests (LDT) (some like 17gb hash), takes ~14min with parallel execution
for (const k in PLATFORMS) acvpTests(false, k, PLATFORMS[k]);
for (const k in PLATFORMS) acvpTests(true, k, PLATFORMS[k]);

startTests(import.meta.url);
