#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Run the grove-packet v1.1 Conformance Delta vectors (12, 13, 14) in Node 18+.
// usage: node run_delta.mjs [--vectors=DIR] [--emit=FILE] [--quiet] [--no-cli]
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as g from './gp_core.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

class Runner {
  constructor(quiet) { this.n = 0; this.fail = []; this.quiet = quiet; this.emit = { impl: 'python', 12: {}, 13: {}, 14: {} }; }
  check(name, ok, detail = '') {
    this.n++;
    if (!ok) { this.fail.push(name + (detail ? ' :: ' + detail : '')); if (!this.quiet) console.log('FAIL', name, detail); }
  }
}
function outcome(fn) { try { fn(); return 'accept'; } catch (e) { if (e instanceof g.GPError) return e.code; throw e; } }
const eqJcs = (a, b) => g.jcs(a).equals(g.jcs(b));

function lastTag(recorded, digest) {
  let t = null;
  for (const r of recorded) for (const x of [...(r.intake.tags || []), ...(r.intake.retag || [])]) if (x.digest === digest) t = x.tag;
  return t;
}

function runScenario(R, file, s, keys) {
  const tag = file + '/' + s.name;
  const grove = new g.Grove(s.genesis, s.vault === undefined ? null : s.vault);
  const got = [];
  const ex = s.expect;
  const cps = new Set((ex.checkpoints || []).map((c) => c.log_size));
  const cpSeen = {};
  const recorded = [];
  s.entries.forEach((e, i) => {
    const ent = { packet: e.packet };
    if (e.disclosures) ent.disclosures = e.disclosures;
    let rec = null;
    const code = outcome(() => { rec = grove.submit(ent); });
    got.push(code);
    R.check(`${tag}#${i} ${e.note}`, code === e.expect, `expected ${e.expect} got ${code}`);
    if (code === 'accept') recorded.push({ packet: e.packet, intake: rec.intake });
    if (cps.has(grove.log_size)) cpSeen[String(grove.log_size)] = { head: grove.head, state_hash: grove.stateHash() };
    if (keys[e.signer]) {
      const again = g.signPacket(e.packet, Buffer.from(keys[e.signer].seed_hex, 'hex'));
      R.check(`${tag}#${i} resign`, eqJcs(again, e.packet));
    }
  });
  R.check(tag + ' log_size', grove.log_size === ex.log_size);
  R.check(tag + ' head', grove.head === ex.head);
  R.check(tag + ' state_hash', grove.stateHash() === ex.state_hash, 'got ' + grove.stateHash());
  R.check(tag + ' tainted', eqJcs([...grove.tainted].sort(), ex.tainted));
  const reg = {};
  for (const [k, v] of Object.entries(grove.registry)) reg[k] = { member_id: v.member_id, roles: v.roles, until: v.until, reason: v.reason };
  R.check(tag + ' registry', eqJcs(reg, ex.registry));
  const em = { outcomes: got, state_hash: grove.stateHash(), head: grove.head, checkpoints: cpSeen };
  if (ex.checkpoints) {
    for (const c of ex.checkpoints) {
      const seen = cpSeen[String(c.log_size)] || {};
      R.check(`${tag} checkpoint@${c.log_size}`, seen.state_hash === c.state_hash && seen.head === c.head);
    }
    R.check(tag + ' recorded_log', eqJcs(recorded, ex.recorded_log));
    const va = { match_keys: Object.keys(grove.vault.match_keys).sort(), data: Object.keys(grove.vault.data).sort() };
    R.check(tag + ' vault_after', eqJcs(va, ex.vault_after), JSON.stringify(va));
    for (const [a, b] of ex.equal_tags) {
      const ta = lastTag(recorded, a), tb = lastTag(recorded, b);
      R.check(tag + ' equal_tags', ta !== null && ta === tb);
    }
    for (const d of ex.erased) R.check(tag + ' erased', grove.erasable[d].status === 'erased' && !(d in grove.vault.data));
    const rp = new g.Grove(s.genesis, null, 'replay');
    const rpCp = {};
    for (const r of ex.recorded_log) {
      const code = outcome(() => rp.submit(r));
      R.check(tag + ' replay accept', code === 'accept', code);
      rpCp[rp.log_size] = rp.stateHash();
    }
    for (const c of ex.checkpoints) R.check(`${tag} replay checkpoint@${c.log_size}`, rpCp[c.log_size] === c.state_hash);
    R.check(tag + ' replay final', rp.stateHash() === ex.state_hash);
    em.replay_state_hash = rp.stateHash();
    em.vault_after = va;
  }
  R.emit[file][s.name] = em;
}

function run12(R, v) {
  for (const c of v.genesis_cases) {
    const code = outcome(() => new g.Grove(c.genesis, { match_keys: {}, data: {} }, 'replay'));
    R.check('12/genesis/' + c.name, code === c.expect, code);
    R.emit['12']['genesis/' + c.name] = code;
  }
  for (const s of v.scenarios) runScenario(R, '12', s, v.keys);
}

function run13(R, v) {
  for (const t of v.tag_cases) {
    let out;
    try {
      const key = g.b64d(t.key);
      out = { tag: g.matchTag(key, t.path, t.value), frame_hex: g.matchFrame(t.path, t.value).toString('hex') };
    } catch (e) { if (!(e instanceof g.GPError)) throw e; out = { error: e.code }; }
    R.check('13/tag/' + t.name, eqJcs(out, t.expect), JSON.stringify(out));
    R.emit['13']['tag/' + t.name] = out;
  }
  const by = Object.fromEntries(v.tag_cases.map((t) => [t.name, t]));
  for (const pr of v.tag_pairs) {
    const a = by[pr.a], b = by[pr.b];
    const naive = Buffer.concat([Buffer.from(a.path), g.jcs(a.value)]).equals(Buffer.concat([Buffer.from(b.path), g.jcs(b.value)]));
    R.check(`13/pair/${pr.a}~${pr.b} naive`, naive === pr.naive_concat_equal);
    const ka = g.matchTag(g.b64d(a.key), a.path, a.value), kb = g.matchTag(g.b64d(b.key), b.path, b.value);
    R.check(`13/pair/${pr.a}~${pr.b} framed`, (ka === kb) === pr.tags_equal);
  }
  for (const c of v.commits) {
    const got = g.epochCommit(c.epoch, g.b64d(c.key));
    R.check('13/commit/' + c.epoch, got === c.commit);
    R.emit['13']['commit/' + c.epoch] = got;
  }
  for (const c of v.genesis_vault_cases) {
    const code = outcome(() => new g.Grove(v.genesis, c.vault));
    R.check('13/genesis_vault/' + c.name, code === c.expect, code);
    R.emit['13']['genesis_vault/' + c.name] = code;
  }
  for (const s of v.scenarios) runScenario(R, '13', s, v.keys);
}

function run14(R, v, cli) {
  for (const w of v.wire_cases) {
    const { kind: k, input: inp } = w;
    let out;
    try {
      if (k === 'json') out = { jcs_hex: g.jcs(g.parseJson(Buffer.from(inp.hex, 'hex'))).toString('hex') };
      else if (k === 'b64url') out = { hex: g.b64d(inp.s).toString('hex') };
      else if (k === 'time') { g.checkTime(inp.s); out = { ok: true }; } else if (k === 'ed25519') {
        g.edVerify(Buffer.from(inp.pub_hex, 'hex'), Buffer.from(inp.msg_hex, 'hex'), Buffer.from(inp.sig_hex, 'hex'));
        out = { ok: true };
      } else if (k === 'packet') {
        const p = g.validateValue(inp.packet);
        g.checkSchema(p);
        g.verifyPacketCrypto(p);
        out = { ok: true };
      } else out = { error: 'unknown kind' };
    } catch (e) { if (!(e instanceof g.GPError)) throw e; out = { error: e.code }; }
    R.check(`14/wire/${k}/${w.name}`, eqJcs(out, w.expect), JSON.stringify(out));
    R.emit['14'][`wire/${k}/${w.name}`] = out;
  }
  if (!cli) return;
  const cliPath = path.join(HERE, 'gp_cli.mjs');
  for (const c of v.cli_cases) {
    const pr = spawnSync(process.execPath, [cliPath, ...c.argv], { input: Buffer.from(c.stdin_hex, 'hex') });
    const out = pr.stdout;
    R.check(`14/cli/${c.name} exit`, pr.status === c.expect_exit, `exit ${pr.status} stderr ${pr.stderr}`);
    R.check(`14/cli/${c.name} bytes`, out.toString('hex') === c.expect_stdout_hex, JSON.stringify(out.toString('utf8').slice(0, 120)));
    R.check(`14/cli/${c.name} lf-only`, !out.includes(13));
    R.emit['14']['cli/' + c.name] = { exit: pr.status, stdout_hex: out.toString('hex') };
  }
}

function main(argv) {
  let vdir = path.join(HERE, '..', 'vectors');
  let emit = null, quiet = false, cli = true;
  for (const a of argv) {
    if (a.startsWith('--vectors=')) vdir = a.slice(10);
    else if (a.startsWith('--emit=')) emit = a.slice(7);
    else if (a === '--quiet') quiet = true;
    else if (a === '--no-cli') cli = false;
    else { process.stderr.write('unknown argument: ' + a + '\n'); return 2; }
  }
  const R = new Runner(quiet);
  R.emit.impl = 'node';
  const load = (n) => JSON.parse(fs.readFileSync(path.join(vdir, n), 'utf8'));
  run12(R, load('12-role-binding.json'));
  run13(R, load('13-match-epoch.json'));
  run14(R, load('14-cli-portability.json'), cli);
  if (emit) fs.writeFileSync(emit, Buffer.concat([g.jcs(R.emit), Buffer.from('\n')]));
  const status = R.fail.length ? 'FAIL' : 'PASS';
  process.stdout.write(`node ${process.version}: ${status} ${R.n - R.fail.length}/${R.n} checks\n`);
  return R.fail.length ? 1 : 0;
}
process.exitCode = main(process.argv.slice(2));
