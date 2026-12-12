#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Run every grove-packet.v1 conformance vector against the Node implementation.
// Usage: node run_vectors.mjs [VECTORS_DIR] [-v]   (exit 0 only on 100% pass)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { jcs } from './src/codec.mjs';
import { runCase, same } from './src/conformance.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const verbose = process.argv.includes('-v');
const args = process.argv.slice(2).filter((a) => a !== '-v');
const vdir = args[0] || path.join(here, '..', 'vectors');
const files = fs.readdirSync(vdir).filter((f) => f.endsWith('.json') && f !== 'manifest.json').sort();
let total = 0; let passed = 0;
for (const f of files) {
  const suite = JSON.parse(fs.readFileSync(path.join(vdir, f), 'utf8'));
  let fp = 0;
  for (const c of suite.cases) {
    total++;
    let actual;
    try { actual = runCase(c); } catch (e) { actual = { crash: String(e && e.stack || e) }; }
    if (same(actual, c.expect)) {
      passed++; fp++;
      if (verbose) console.log(`  ok   ${f} :: ${c.name}`);
    } else {
      console.log(`  FAIL ${f} :: ${c.name}`);
      console.log(`       expected: ${jcs(c.expect).slice(0, 400)}`);
      console.log(`       actual:   ${JSON.stringify(actual).slice(0, 400)}`);
    }
  }
  console.log(`${f.padEnd(28)} ${String(fp).padStart(4)}/${String(suite.cases.length).padEnd(4)}`);
}
console.log(`node: ${passed}/${total} conformance cases passed`);
process.exit(passed === total && total > 0 ? 0 : 1);
