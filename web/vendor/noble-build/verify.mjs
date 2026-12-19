// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Builds the bundle from the pinned releases and checks that it is byte-identical to the committed web/vendor/noble-2.js.
// Run: npm ci && npm run verify   (in web/vendor/noble-build). Exit code 0 = identical.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const EXPECTED = '47022c04bd8076599e4379361d5eb61a90a54b338c770de15ca052a32e00149e';
const here = new URL('.', import.meta.url);
execFileSync(process.execPath, [new URL('node_modules/esbuild/bin/esbuild', here).pathname.replace(/^\/([A-Za-z]:)/, '$1'),
  'entry.js', '--bundle', '--format=esm', '--minify', '--outfile=out/noble-2.js', '--log-level=error'], { cwd: here, stdio: 'inherit' });
const sha = (f) => createHash('sha256').update(readFileSync(new URL(f, here))).digest('hex');
const built = sha('out/noble-2.js'), committed = sha('../noble-2.js');
console.log(`built     ${built}\ncommitted ${committed}\nexpected  ${EXPECTED}`);
if (built !== committed || committed !== EXPECTED) {
  console.error('MISMATCH: web/vendor/noble-2.js is not the bundle of the pinned releases.');
  process.exit(1);
}
console.log('identical');
