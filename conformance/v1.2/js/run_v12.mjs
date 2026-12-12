#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Run the grove-packet v1.2 Conformance Delta vectors (15, 16, 17, 18) in Node.
// usage: node run_v12.mjs [--vectors=DIR] [--emit=FILE] [--quiet] [--no-cli]
// Exit 0 only when every check passes. Node 18+ built-ins only.
// Mirrors python/run_v12.py check for check; --emit output must match it byte for byte.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as g from './gp_v12.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FILES = ['15-fork-quarantine.json', '16-predicates.json', '17-vault-aead.json', '18-merkle-ring2.json'];
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

class Runner {
  constructor(quiet) { this.n = 0; this.fail = []; this.quiet = quiet; this.emit = { impl: 'node', 15: {}, 16: {}, 17: {}, 18: {} }; }
  check(name, ok, detail = '') {
    this.n++;
    if (!ok) {
      this.fail.push(name + (detail ? ' :: ' + detail : ''));
      if (!this.quiet) fs.writeSync(1, 'FAIL ' + name + ' ' + detail + '\n');
    }
  }
}
function result(fn) {
  try { return fn(); } catch (e) { if (e instanceof g.GPError) return { error: e.code }; throw e; }
}
const same = (a, b) => g.jcs(a).equals(g.jcs(b));
const hex = (s) => Buffer.from(s, 'hex');
const show = (v) => JSON.stringify(v === undefined ? null : v).slice(0, 200);
function registryView(gr) {
  const o = {};
  for (const [k, v] of Object.entries(gr.registry)) o[k] = { member_id: v.member_id, roles: v.roles, until: v.until, reason: v.reason };
  return o;
}

function runScenario(R, file, s, keys) {
  const tag = file + '/' + s.name;
  const grove = new g.Grove(s.genesis, has(s, 'vault') ? s.vault : null);
  const ex = s.expect;
  const cps = new Set(ex.checkpoints.map((c) => c.log_size));
  const got = [], seen = {}, recorded = [];
  s.entries.forEach((e, i) => {
    const ent = { packet: e.packet };
    if (has(e, 'disclosures')) ent.disclosures = e.disclosures;
    let code, ack = null;
    try {
      const rec = grove.submit(ent);
      code = has(rec.intake, 'fork') ? 'quarantine' : 'accept';
      recorded.push({ packet: e.packet, intake: rec.intake });
    } catch (err) {
      if (!(err instanceof g.GPError)) throw err;
      code = err.code; ack = err.ack;
    }
    got.push([code, ack]);
    R.check(`${tag}#${i} ${e.note}`, code === e.expect, `expected ${e.expect} got ${code}`);
    R.check(`${tag}#${i} ack`, same(ack, has(e, 'expect_ack') ? e.expect_ack : null), show(ack));
    if (cps.has(grove.log_size)) seen[String(grove.log_size)] = { head: grove.head, state_hash: grove.stateHash() };
    if (!has(e, 'resign') || e.resign) {
      const again = g.signPacket(e.packet, hex(keys[e.signer].seed_hex));
      R.check(`${tag}#${i} resign`, same(again, e.packet));
    }
  });
  R.check(tag + ' log_size', grove.log_size === ex.log_size);
  R.check(tag + ' head', grove.head === ex.head);
  R.check(tag + ' state_hash', grove.stateHash() === ex.state_hash, 'got ' + grove.stateHash());
  R.check(tag + ' registry', same(registryView(grove), ex.registry));
  R.check(tag + ' tainted', same([...grove.tainted].sort(), ex.tainted));
  R.check(tag + ' quarantine', same(grove.quarantine, ex.quarantine));
  R.check(tag + ' recorded_log', same(recorded, ex.recorded_log));
  for (const c of ex.checkpoints) {
    const sn = seen[String(c.log_size)] || {};
    R.check(`${tag} checkpoint@${c.log_size}`, sn.head === c.head && sn.state_hash === c.state_hash);
  }
  const rp = new g.Grove(s.genesis, null, 'replay');
  const rpCp = {};
  for (const r of ex.recorded_log) {
    const code = result(() => { rp.submit(r); return 'accept'; });
    R.check(tag + ' replay accept', code === 'accept', show(code));
    rpCp[rp.log_size] = rp.stateHash();
  }
  for (const c of ex.checkpoints) R.check(`${tag} replay checkpoint@${c.log_size}`, rpCp[c.log_size] === c.state_hash);
  R.check(tag + ' replay final', rp.stateHash() === ex.state_hash);
  const em = { outcomes: got, head: grove.head, state_hash: grove.stateHash(), replay_state_hash: rp.stateHash(),
    checkpoints: seen, quarantine: grove.quarantine, registry: registryView(grove) };
  R.emit[file][s.name] = em;
  return [grove, em];
}

function run15(R, v) {
  const by = {};
  for (const s of v.scenarios) {
    const [, em] = runScenario(R, '15', s, v.keys);
    by[s.name] = em;
    if (has(s, 'fork_proof')) {
      const out = result(() => ({ ids: g.verifyForkProof(s.fork_proof) }));
      R.check(`15/${s.name} fork_proof`, same(out, { ids: s.expect.fork_proof_ids }), show(out));
      R.emit['15'][s.name + '/fork_proof'] = out;
    }
  }
  for (const c of v.fork_proofs) {
    const out = result(() => ({ ids: g.verifyForkProof(c.proof) }));
    R.check('15/fork_proof/' + c.name, same(out, c.expect), show(out));
    R.emit['15']['fork_proof/' + c.name] = out;
  }
  for (const pr of v.replica_pairs) {
    const eq = same(by[pr.a].quarantine, by[pr.b].quarantine);
    R.check(`15/replicas ${pr.a}~${pr.b}`, eq === pr.same_quarantine && eq);
  }
}

function runCliCases(R, file, cases, cli) {
  if (!cli) return;
  const p = path.join(HERE, 'gp_v12_cli.mjs');
  for (const c of cases) {
    const pr = spawnSync(process.execPath, [p, ...c.argv], { input: hex(c.stdin_hex) });
    const n = `${file}/cli/${c.name}`;
    R.check(n + ' exit', pr.status === c.expect_exit, `exit ${pr.status} ${pr.stderr.toString().slice(-160)}`);
    R.check(n + ' bytes', pr.stdout.toString('hex') === c.expect_stdout_hex, JSON.stringify(pr.stdout.toString().slice(0, 100)));
    R.check(n + ' lf-only', !pr.stdout.includes(0x0d));
    R.emit[file]['cli/' + c.name] = { exit: pr.status, stdout_hex: pr.stdout.toString('hex') };
  }
}

function run16(R, v, cli) {
  const T = v.tables;
  for (const c of v.cases) {
    const out = result(() => g.evalPredicate(c.predicate, T[c.tables]));
    R.check('16/' + c.name, same(out, c.expect), show(out));
    R.emit['16'][c.name] = out;
  }
  for (const c of v.tier_cases) {
    const out = result(() => g.claimStatus(c.contract, T[c.tables], c.receipts));
    R.check('16/tier/' + c.name, same(out, c.expect), show(out));
    R.emit['16']['tier/' + c.name] = out;
  }
  for (const c of v.decimal_cases) {
    const d = g.decParse(c.s);
    const out = d === null ? null : g.decStr(d);
    R.check('16/decimal/' + JSON.stringify(c.s), out === c.canonical, String(out));
    R.emit['16']['decimal/' + c.s] = out;
  }
  for (const c of v.decimal_sums) {
    const out = g.decStr(g.decParse(c.a) + g.decParse(c.b));
    R.check(`16/decimal-sum/${c.a}+${c.b}`, out === c.sum, out);
    R.emit['16'][`sum/${c.a}+${c.b}`] = out;
  }
  runCliCases(R, '16', v.cli_cases, cli);
}

function run17(R, v, cli) {
  const E = R.emit['17'];
  for (const c of v.gcm_kat) {
    const [k, iv, a, p] = [c.key, c.iv, c.aad, c.pt].map(hex);
    const [ct, tg] = g.gcmEncrypt(k, iv, a, p);
    R.check('17/kat/' + c.name, ct.toString('hex') === c.ct && tg.toString('hex') === c.tag);
    const out = { ct: ct.toString('hex'), tag: tg.toString('hex') };
    const pt = result(() => g.gcmDecrypt(k, iv, a, ct, tg).toString('hex'));
    R.check(`17/kat/${c.name} decrypt`, pt === c.pt);
    if (iv.length === 12) R.check(`17/kat/${c.name} aead`, g.aeadSeal(k, iv, a, p).toString('hex') === c.ct + c.tag);
    else {
      out.aead = result(() => g.aeadSeal(k, iv, a, p).toString('hex'));
      R.check(`17/kat/${c.name} aead rejects iv`, same(out.aead, { error: 'E_VAULT_NONCE' }));
    }
    E['kat/' + c.name] = out;
  }
  for (const c of v.gcm_decrypt_kat) {
    const [k, iv, a, ct, tg] = [c.key, c.iv, c.aad, c.ct, c.tag].map(hex);
    const out = result(() => ({ pt: g.gcmDecrypt(k, iv, a, ct, tg).toString('hex') }));
    R.check('17/dkat/' + c.name, same(out, c.expect), show(out));
    E['dkat/' + c.name] = out;
  }
  for (const c of v.aead_cases) {
    const [k, n, a, d] = [c.key, c.nonce, c.aad, c.data].map(hex);
    const out = c.op === 'seal' ? result(() => ({ sealed: g.aeadSeal(k, n, a, d).toString('hex') }))
      : result(() => ({ pt: g.aeadOpen(k, n, a, d).toString('hex') }));
    R.check('17/aead/' + c.name, same(out, c.expect), show(out));
    E['aead/' + c.name] = out;
  }
  for (const c of v.vault_records) {
    const rec = g.vaultSealRecord(g.b64d(c.key), g.b64d(c.nonce), c.grove, c.epoch, c.packet, c.pointer, c.disclosure);
    const aad = g.vaultAad(c.grove, c.epoch, c.packet, c.pointer, g.disclosureDigest(c.disclosure));
    R.check('17/record/' + c.name, same(rec, c.expect));
    R.check(`17/record/${c.name} aad`, aad.toString('hex') === c.aad_hex);
    E['record/' + c.name] = { record: rec, aad_hex: aad.toString('hex') };
  }
  for (const c of v.open_cases) {
    const out = result(() => ({ disclosure: g.vaultOpenRecord(c.record, c.key) }));
    R.check('17/open/' + c.name, same(out, c.expect), show(out));
    E['open/' + c.name] = out;
  }
  for (const c of v.uniqueness_cases) {
    const out = result(() => { g.vaultCheckUnique(c.records, c.data_keys, c.new_record, g.b64d(c.new_key)); return { ok: true }; });
    R.check('17/unique/' + c.name, same(out, c.expect), show(out));
    E['unique/' + c.name] = out;
  }
  for (const s of v.scenarios) {
    const [grove, em] = runScenario(R, '17', s, v.keys);
    const ex = s.expect, tag = '17/' + s.name, va = grove.vault;
    R.check(tag + ' vault records', same(va.records, ex.vault_records));
    R.check(tag + ' data keys after', same(Object.keys(va.data_keys).sort(), ex.vault_data_keys_after));
    R.check(tag + ' match keys after', same(Object.keys(va.match_keys).sort(), ex.match_keys_after));
    const nonces = Object.values(va.records).map((r) => r.nonce);
    R.check(tag + ' nonces unique', new Set(nonces).size === nonces.length);
    for (const d of ex.erased) R.check(tag + ' erased', grove.erasable[d].status === 'erased' && !has(va.data_keys, d) && has(va.records, d));
    const opened = {};
    for (const [d, want] of Object.entries(ex.open_after)) {
      opened[d] = result(() => ({ disclosure: g.vaultOpenRecord(va.records[d], has(va.data_keys, d) ? va.data_keys[d] : null) }));
      R.check(tag + ' open after erase', same(opened[d], want), show(opened[d]));
    }
    for (const [d, want] of Object.entries(ex.open_before_erase)) {
      const gotb = result(() => ({ disclosure: g.vaultOpenRecord(va.records[d], ex.vault_data_keys_before_erase[d]) }));
      R.check(tag + ' open before erase', same(gotb, want), show(gotb));
    }
    const pl = new g.Grove(s.genesis, { match_keys: s.vault.match_keys, data: {} });
    for (const e of s.entries) {
      const en = { packet: e.packet };
      if (has(e, 'disclosures')) en.disclosures = e.disclosures;
      result(() => pl.submit(en));
    }
    R.check(tag + ' plaintext-vault parity', pl.stateHash() === ex.plaintext_vault_state_hash && pl.stateHash() === grove.stateHash());
    Object.assign(em, { vault_records: va.records, open_after: opened, plaintext_state_hash: pl.stateHash() });
  }
  runCliCases(R, '17', v.cli_cases, cli);
}

function naive(ls) {
  if (ls.length === 1) return g.sha256(ls[0]);
  const k = g.splitK(ls.length);
  return g.sha256(Buffer.concat([naive(ls.slice(0, k)), naive(ls.slice(k))]));
}

function run18(R, v, cli) {
  const E = R.emit['18'];
  const leaves = v.leaves_hex.map(hex);
  for (const [n, root] of Object.entries(v.roots)) {
    const got = g.mth(leaves.slice(0, Number(n))).toString('hex');
    R.check('18/root/' + n, got === root, got);
    E['root/' + n] = got;
  }
  const hexes = (a) => a.map((h) => h.toString('hex'));
  for (const c of v.inclusion_cases) {
    const out = result(() => { g.verifyInclusion(c.leaf, c.index, c.size, c.proof, c.root); return { ok: true }; });
    R.check('18/inclusion/' + c.name, same(out, c.expect), show(out));
    E['inclusion/' + c.name] = out;
    if (c.name.startsWith('valid/')) R.check(`18/inclusion/${c.name} path`, same(hexes(g.inclusionPath(c.index, leaves.slice(0, c.size))), c.proof));
  }
  for (const c of v.consistency_cases) {
    const out = result(() => { g.verifyConsistency(c.first, c.second, c.root1, c.root2, c.proof); return { ok: true }; });
    R.check('18/consistency/' + c.name, same(out, c.expect), show(out));
    E['consistency/' + c.name] = out;
    if (c.name.startsWith('valid/')) R.check(`18/consistency/${c.name} path`, same(hexes(g.consistencyPath(c.first, leaves.slice(0, c.second))), c.proof));
  }
  const sp = v.second_preimage;
  const honest = sp.leaves_hex.map(hex), forged = sp.forged_leaves_hex.map(hex);
  R.check('18/second-preimage rfc9162', g.mth(forged).equals(g.mth(honest)) === sp.rfc9162_root_equal);
  R.check('18/second-preimage naive', naive(forged).equals(naive(honest)) === sp.naive_root_equal);
  const r2 = v.ring2;
  const rp = new g.Grove(r2.genesis, null, 'replay');
  const bySize = {};
  for (const c of r2.checkpoints) (bySize[c.envelope.checkpoint.log_size] = bySize[c.envelope.checkpoint.log_size] || []).push(c);
  const snaps = {};
  const checkCps = () => {
    for (const c of bySize[rp.log_size] || []) {
      let code = 'accept';
      try { g.verifyCheckpoint(c.envelope, rp); } catch (e) { if (!(e instanceof g.GPError)) throw e; code = e.code; }
      R.check('18/checkpoint/' + c.name, code === c.expect, code);
      E['checkpoint/' + c.name] = code;
    }
    if (rp.log_size === 7) {
      for (const c of r2.equivocation_cases) {
        const out = result(() => g.checkpointEquivocation(c.a, c.b, rp));
        R.check('18/equivocation/' + c.name, same(out, c.expect), show(out));
        E['equivocation/' + c.name] = out;
      }
    }
    snaps[rp.log_size] = rp.merkleRoot().toString('hex');
  };
  checkCps();
  for (const r of r2.recorded_log) {
    const code = result(() => { rp.submit(r); return 'accept'; });
    R.check('18/ring2 replay accept', code === 'accept', show(code));
    checkCps();
  }
  const fin = { head: rp.head, root: rp.merkleRoot().toString('hex'), state_hash: rp.stateHash() };
  R.check('18/ring2 final', rp.log_size === r2.log_size && same(fin, r2.final));
  E['ring2/final'] = fin;
  const ents = rp.leaves();
  for (const c of r2.checkpoint_consistency) {
    const m = c.first, n = c.second;
    R.check(`18/ring2/consistency ${m}-${n} path`, same(hexes(g.consistencyPath(m, ents.slice(0, n))), c.proof));
    const out = result(() => { g.verifyConsistency(m, n, snaps[m], snaps[n], c.proof); return { ok: true }; });
    R.check(`18/ring2/consistency ${m}-${n}`, same(out, { ok: true }), show(out));
  }
  for (const c of r2.entry_inclusion) {
    const i = c.index;
    const ok = result(() => { g.verifyInclusion(ents[i].toString('hex'), i, rp.log_size, c.proof, fin.root); return { ok: true }; });
    R.check(`18/ring2/inclusion ${i}`, same(hexes(g.inclusionPath(i, ents)), c.proof) && same(ok, { ok: true }), show(ok));
  }
  const r1 = v.ring1_checkpoint;
  const gr1 = new g.Grove(r1.genesis, null, 'replay');
  let code = result(() => { g.verifyCheckpoint(r1.envelope, gr1); return 'accept'; });
  code = typeof code === 'object' ? code.error : code;
  R.check('18/ring1 checkpoint', code === r1.expect, String(code));
  E.ring1 = code;
  runCliCases(R, '18', v.cli_cases, cli);
}

function main(argv) {
  let vdir = path.join(HERE, '..', 'vectors');
  let emit = null, quiet = false, cli = true;
  for (const a of argv) {
    if (a.startsWith('--vectors=')) vdir = a.slice(10);
    else if (a.startsWith('--emit=')) emit = a.slice(7);
    else if (a === '--quiet') quiet = true;
    else if (a === '--no-cli') cli = false;
    else { fs.writeSync(2, 'unknown argument: ' + a + '\n'); return 2; }
  }
  const R = new Runner(quiet);
  const vec = {};
  for (const n of FILES) vec[n.slice(0, 2)] = g.parseJson(fs.readFileSync(path.join(vdir, n)));
  run15(R, vec['15']);
  run16(R, vec['16'], cli);
  run17(R, vec['17'], cli);
  run18(R, vec['18'], cli);
  if (emit) fs.writeFileSync(emit, Buffer.concat([g.jcs(R.emit), Buffer.from('\n')]));
  if (R.fail.length && quiet) for (const x of R.fail.slice(0, 20)) fs.writeSync(1, 'FAIL ' + x + '\n');
  fs.writeSync(1, `node ${process.version}: ${R.fail.length ? 'FAIL' : 'PASS'} ${R.n - R.fail.length}/${R.n} checks\n`);
  return R.fail.length ? 1 : 0;
}

process.exitCode = main(process.argv.slice(2));
