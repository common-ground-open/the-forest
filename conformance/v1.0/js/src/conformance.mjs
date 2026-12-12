// SPDX-License-Identifier: Apache-2.0
// Executes one conformance vector case and returns the actual result object.
import { GPError, b64uDecode, es6Number, jcs, parseJson, parseJsonBytes } from './codec.mjs';
import * as ed from './ed25519.mjs';
import { runGuards } from './guards.mjs';
import { matchTag, reconcile, verifyChain } from './ledger.mjs';
import { redact, signPacket, signTrace, tryVerify, verify } from './packet.mjs';
import { checkCitations, render } from './render.mjs';

const hex = (h) => Buffer.from(h, 'hex');

function exec(op, i) {
  switch (op) {
    case 'number': return { out: es6Number(hex(i.bits).readDoubleBE(0)) };
    case 'jcs': return { out: jcs('hex' in i ? parseJsonBytes(hex(i.hex)) : parseJson(i.text)) };
    case 'b64': return { hex: b64uDecode(i.text).toString('hex') };
    case 'ed25519_sign': return { pub: ed.publicKey(hex(i.seed)).toString('hex'), sig: ed.sign(hex(i.seed), hex(i.msg)).toString('hex') };
    case 'ed25519_verify': ed.verify(hex(i.pub), hex(i.msg), hex(i.sig)); return { ok: true };
    case 'packet_sign': return signTrace(i.unsigned, hex(i.seed));
    case 'verify': {
      const r = tryVerify(i.packet, i.disclosures);
      return r.ok ? { ok: true, id: r.id, disclosed: r.disclosed } : { ok: false, error: r.error };
    }
    case 'redact': {
      const u = { ...i.unsigned };
      const [body, ds] = redact(u.body, i.pointers, { salts: i.salts.map(b64uDecode), decoys: i.decoys });
      u.body = body;
      u.sd = { alg: 'sha-256' };
      return { packet: signPacket(u, hex(i.seed)), disclosures: ds };
    }
    case 'matchtag': return { tag: matchTag(b64uDecode(i.key), i.path, i.value) };
    case 'chain': {
      const r = verifyChain(i.packets.map((t) => verify(t).packet));
      delete r.quarantined;
      return r;
    }
    case 'reconcile': return reconcile(i.log, i.config, i.store);
    case 'replay': return { state_hashes: i.orders.map((o) => reconcile(o.map((k) => i.log[k]), i.config).state_hash) };
    case 'erase_parity': {
      const r1 = reconcile(i.log, i.config, i.store);
      const r2 = reconcile(i.log, i.config, r1.store_after);
      return {
        state_hash_before: r1.state_hash, state_hash_after: r2.state_hash, shredded: r1.shredded,
        store_after: r1.store_after, reshredded: r2.shredded,
      };
    }
    case 'sod': {
      const st = reconcile(i.log, i.config).state;
      return { intents: st.intents, receipts: st.receipts };
    }
    case 'guards': return { failed: runGuards(i.packet, i.context, i.disclosures).failed };
    case 'render': return { text: render(i.packets.map((t) => verify(t).packet), i.disclosures, i.reveal || false) };
    case 'cite': return checkCitations(i.text, i.ids);
    default: throw new Error('unknown op ' + op);
  }
}

export function runCase(c) {
  try { return exec(c.op, c.input || {}); } catch (e) {
    if (e instanceof GPError) return { error: e.code };
    throw e;
  }
}

export const same = (a, b) => jcs(a) === jcs(b);
