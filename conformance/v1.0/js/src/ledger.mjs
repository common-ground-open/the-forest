// SPDX-License-Identifier: Apache-2.0
// Export chains, separation of duties, erasure match tags and Reconcile.
import { GPError, b64uDecode, b64uEncode, has, jcsBytes, obj } from './codec.mjs';
import { hmacSha256, sha256 } from './ed25519.mjs';
import { allSdDigests, disclosureDigest, tryVerify, verifyDisclosures } from './packet.mjs';

export const STATE_VERSION = 'grove-packet.v1/state';
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const sortU = (xs) => [...new Set(xs)].sort();

export function matchTag(matchKey, fieldPath, value) {
  if (fieldPath.includes('\u0000')) throw new GPError('E_POINTER', fieldPath, 'field_path must not contain NUL');
  if (matchKey.length < 32) throw new GPError('E_MATCH_KEY', '', 'match_key must be at least 32 bytes');
  const msg = Buffer.concat([Buffer.from(fieldPath, 'utf8'), Buffer.from([0]), jcsBytes(value)]);
  return b64uEncode(hmacSha256(matchKey, msg));
}

export function verifyChain(packets) {
  const byId = new Map();
  let resends = 0;
  for (const p of packets) { if (byId.has(p.id)) resends++; else byId.set(p.id, p); }
  const groups = new Map();
  for (const p of byId.values()) {
    const gk = p.issuer.key + '\u0000' + p.audience.grove;
    if (!groups.has(gk)) groups.set(gk, { key: p.issuer.key, grove: p.audience.grove, seqs: new Map() });
    const sm = groups.get(gk).seqs;
    if (!sm.has(p.chain.seq)) sm.set(p.chain.seq, []);
    sm.get(p.chain.seq).push(p);
  }
  const applied = []; const held = []; const quarantined = new Set(); const events = [];
  const order = [...groups.values()].sort((a, b) => cmp(a.key, b.key) || cmp(a.grove, b.grove));
  for (const { key, grove, seqs } of order) {
    const forks = [...seqs.entries()].filter(([, ps]) => ps.length > 1).map(([s]) => s).sort((a, b) => a - b);
    if (forks.length) {
      quarantined.add(key);
      for (const s of forks) events.push({ code: 'E_CHAIN_FORK', key, grove, seq: s });
      continue;
    }
    const top = Math.max(...seqs.keys());
    let prevId = null;
    for (let s = 0; s <= top; s++) {
      if (!seqs.has(s)) {
        events.push({ code: 'E_CHAIN_GAP', key, grove, seq: s });
        for (const [t, ps] of seqs) if (t > s) for (const q of ps) held.push(q.id);
        break;
      }
      const p = seqs.get(s)[0];
      if (s > 0 && p.chain.prev !== prevId) {
        events.push({ code: 'E_CHAIN_PREV_MISMATCH', key, grove, seq: s });
        for (const [t, ps] of seqs) if (t >= s) for (const q of ps) held.push(q.id);
        break;
      }
      applied.push(p.id);
      prevId = p.id;
    }
  }
  const qIds = [...byId.values()].filter((p) => quarantined.has(p.issuer.key)).map((p) => p.id).sort();
  const qs = new Set(qIds);
  events.sort((a, b) => cmp(a.key, b.key) || cmp(a.grove, b.grove) || a.seq - b.seq || cmp(a.code, b.code));
  return {
    applied: applied.filter((i) => !qs.has(i)).sort(), held: held.filter((i) => !qs.has(i)).sort(),
    quarantined_keys: [...quarantined].sort(), quarantined: qIds, resends, events,
  };
}

const ref = (p, rel) => { for (const r of (has(p, 'refs') ? p.refs : [])) if (r.rel === rel) return r.id; return null; };

export function reconcile(log, config, store) {
  const grove = config.grove;
  const rejected = []; const verified = [];
  log.forEach((text, i) => {
    const r = tryVerify(text);
    if (!r.ok) rejected.push({ index: i, error: r.error }); else verified.push(r.packet);
  });
  const local = verified.filter((p) => p.audience.grove === grove);
  const foreign = verified.length - local.length;
  const ch = verifyChain(local);
  const pk = new Map();
  for (const p of local) if (!pk.has(p.id)) pk.set(p.id, p);
  const applied = new Set(ch.applied);
  const sortedApplied = [...applied].sort();

  const revoked = new Set();
  for (const rid of sortedApplied) {
    const r = pk.get(rid);
    if (r.kind !== 'revoke') continue;
    const tgt = ref(r, 'revokes');
    if (applied.has(tgt) && (pk.get(tgt).issuer.key === r.issuer.key || r.issuer.role === 'keeper')) revoked.add(tgt);
  }
  const live = sortedApplied.filter((i) => !revoked.has(i));
  const liveSet = new Set(live);

  const receipts = obj();
  for (const rid of live) {
    const r = pk.get(rid);
    if (r.kind !== 'receipt') continue;
    const tgt = ref(r, 'verifies');
    let status;
    if (!liveSet.has(tgt)) status = 'dangling';
    else if (pk.get(tgt).kind !== 'evidence' || pk.get(tgt).body.tier !== 'contract') status = 'invalid_target';
    else if (pk.get(tgt).issuer.key === r.issuer.key) status = 'void_r2';
    else status = 'counted';
    receipts[rid] = { verifies: tgt, verdict: r.body.verdict, status };
  }

  const approvalsFor = new Map();
  for (const aid of live) {
    const a = pk.get(aid);
    if (a.kind !== 'approval') continue;
    const t = ref(a, 'approves');
    if (!approvalsFor.has(t)) approvalsFor.set(t, []);
    approvalsFor.get(t).push(a);
  }

  const intents = obj();
  const eraseTags = new Set();
  for (const iid of live) {
    const it = pk.get(iid);
    if (it.kind !== 'intent') continue;
    const proposer = it.issuer.key;
    const apps = approvalsFor.get(iid) || [];
    const flags = apps.some((a) => a.issuer.key === proposer) ? ['R1'] : [];
    const eligible = apps.filter((a) => a.issuer.key !== proposer);
    const rejectedBy = eligible.some((a) => a.body.decision === 'reject');
    const ok = eligible.filter((a) => a.body.decision === 'approve');
    const keepers = new Set(ok.filter((a) => a.issuer.role === 'keeper').map((a) => a.issuer.key));
    const approvers = new Set(ok.filter((a) => a.issuer.role === 'approver').map((a) => a.issuer.key));
    const unmet = [];
    if (ok.length === 0) unmet.push('NO_APPROVAL');
    if ((it.body.action === 'config' || it.body.action === 'erase') && keepers.size < 2) unmet.push('R3');
    if (it.audience.ring === 1 && approvers.size < 2) unmet.push('R4');
    const status = rejectedBy ? 'rejected' : (unmet.length === 0 ? 'authorized' : 'pending');
    intents[iid] = { action: it.body.action, ring: it.audience.ring, status, flags, unmet };
    if (status === 'authorized' && it.body.action === 'erase') for (const t of it.body.match_tags) eraseTags.add(t);
  }

  const keys = obj();
  const byTime = [...live].sort((a, b) => cmp(pk.get(a).issued_at, pk.get(b).issued_at) || cmp(a, b));
  for (const kid of byTime) {
    const k = pk.get(kid);
    if (k.kind === 'key') keys[k.body.key] = { role: k.body.role, status: k.body.op === 'retire' ? 'retired' : 'active' };
  }
  for (const qk of ch.quarantined_keys) {
    keys[qk] = { role: has(keys, qk) ? keys[qk].role : 'unknown', status: 'quarantined' };
  }

  const withheld = obj();
  for (const pid of live) {
    const ds = allSdDigests(pk.get(pid).body);
    if (ds.length) withheld[pid] = ds;
  }

  const state = {
    v: STATE_VERSION, grove, applied: sortedApplied, held: ch.held, quarantined_keys: ch.quarantined_keys,
    revoked: [...revoked].sort(), intents, receipts, keys, withheld, erase_tags: [...eraseTags].sort(),
  };
  const stateHash = 'sha256:' + sha256(jcsBytes(state)).toString('hex');

  const shredded = []; const storeAfter = [];
  const mk = config.match_key ? b64uDecode(config.match_key) : null;
  for (const entry of store || []) {
    const p = pk.get(entry.packet_id);
    let hit = false;
    if (p && mk && eraseTags.size) {
      let disc = {};
      try { disc = verifyDisclosures(p, [entry.disclosure]); } catch (e) { if (!(e instanceof GPError)) throw e; }
      for (const ptr of Object.keys(disc)) if (eraseTags.has(matchTag(mk, ptr, disc[ptr]))) hit = true;
    }
    if (hit) shredded.push(disclosureDigest(entry.disclosure)); else storeAfter.push(entry);
  }
  return {
    state, state_hash: stateHash, rejected, resends: ch.resends, foreign, events: ch.events,
    shredded: shredded.sort(), store_after: storeAfter,
  };
}

export { sortU };
