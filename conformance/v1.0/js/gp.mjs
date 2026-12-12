#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// grove-packet.v1 command line (Node reference). Same commands and I/O as python/gp.py:
//   keygen | sign --seed HEX | redact --seed HEX --ptr P... | verify [--disclosures F]
//   guards --grove G --ring N [--disclosures F] | reconcile --config F [--store F]
//   render [--reveal] [--disclosures F] | cite --ids F | matchtag --key K --path P | jcs | numbers
import fs from 'node:fs';
import { GPError, b64uDecode, es6Number, jcs, parseJsonBytes } from './src/codec.mjs';
import * as ed from './src/ed25519.mjs';
import { runGuards } from './src/guards.mjs';
import { matchTag, reconcile } from './src/ledger.mjs';
import { keyString, redact, signPacket, tryVerify, verify } from './src/packet.mjs';
import { checkCitations, render } from './src/render.mjs';

const argv = process.argv.slice(2);
const cmd = argv[0];
const opt = (name) => {
  const pref = '--' + name + '=';
  const eq = argv.find((a) => a.startsWith(pref));
  if (eq !== undefined) return eq.slice(pref.length);
  const i = argv.indexOf('--' + name);
  return i >= 0 ? argv[i + 1] : undefined;
};
const opts = (name) => argv.flatMap((a, i) => (a === '--' + name ? [argv[i + 1]] : []));
const flag = (name) => argv.includes('--' + name);
const stdin = () => fs.readFileSync(0);
const load = (f) => parseJsonBytes(fs.readFileSync(f));
const out = (v) => process.stdout.write(jcs(v) + '\n');
const hex = (h) => Buffer.from(h, 'hex');

function main() {
  switch (cmd) {
    case 'keygen': { const seed = ed.randomBytes(32); out({ seed: seed.toString('hex'), key: keyString(ed.publicKey(seed)) }); return 0; }
    case 'sign': out(signPacket(parseJsonBytes(stdin()), hex(opt('seed')))); return 0;
    case 'redact': {
      const u = parseJsonBytes(stdin());
      const [body, ds] = redact(u.body, opts('ptr'));
      u.body = body; u.sd = { alg: 'sha-256' };
      out({ packet: signPacket(u, hex(opt('seed'))), disclosures: ds });
      return 0;
    }
    case 'verify': {
      const r = tryVerify(stdin(), opt('disclosures') ? load(opt('disclosures')) : undefined);
      delete r.packet;
      out(r);
      return r.ok ? 0 : 1;
    }
    case 'guards': {
      const r = runGuards(stdin(), { audience: { grove: opt('grove'), ring: Number(opt('ring')) } },
        opt('disclosures') ? load(opt('disclosures')) : undefined);
      out(r); return r.failed.length ? 1 : 0;
    }
    case 'reconcile': out(reconcile(parseJsonBytes(stdin()), load(opt('config')), opt('store') ? load(opt('store')) : undefined)); return 0;
    case 'render': {
      const ps = parseJsonBytes(stdin()).map((t) => verify(t).packet);
      process.stdout.write(render(ps, opt('disclosures') ? load(opt('disclosures')) : {}, flag('reveal')));
      return 0;
    }
    case 'cite': { const r = checkCitations(stdin().toString('utf8'), load(opt('ids'))); out(r); return r.ok ? 0 : 1; }
    case 'matchtag': out({ tag: matchTag(b64uDecode(opt('key')), opt('path'), parseJsonBytes(stdin())) }); return 0;
    case 'jcs': process.stdout.write(jcs(parseJsonBytes(stdin()))); return 0;
    case 'numbers': out(JSON.parse(stdin().toString('ascii')).map((b) => es6Number(hex(b).readDoubleBE(0)))); return 0;
    default: process.stderr.write('usage: node gp.mjs <command> (see README.md)\n'); return 64;
  }
}

try { process.exitCode = main(); } catch (e) {
  if (!(e instanceof GPError)) throw e;
  out({ ok: false, error: e.code, path: e.path });
  process.exitCode = 2;
}
