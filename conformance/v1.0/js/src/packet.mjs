// SPDX-License-Identifier: Apache-2.0
// grove-packet.v1 schema, IDs, signing, verification and selective redaction.
// The check ORDER in verifyObject() is normative (SPEC.md section 9).
import {
  GPError, b64uDecode, b64uEncode, b64uIs, clone, firstNonNfc, has, isObj, jcs, jcsBytes, obj,
  parseJson, parseJsonBytes, ptrEscape, ptrSplit, sortKeys,
} from './codec.mjs';
import * as ed from './ed25519.mjs';

export const GP = 'grove-packet.v1';
export const SIG_DOMAIN = Buffer.from('grove-packet.v1/sig\n', 'ascii');
export const MAX_PACKET_BYTES = 65536;
const MAX_SAFE = 2 ** 53 - 1;

const TOP_REQUIRED = ['gp', 'id', 'kind', 'issuer', 'audience', 'issued_at', 'chain', 'body', 'provenance', 'sig'];
const TOP_OPTIONAL = ['refs', 'sd', 'ext'];
export const CORE_KINDS = ['decision', 'pin', 'evidence', 'receipt', 'intent', 'approval', 'revoke', 'key'];
export const ROLES = ['steward', 'keeper', 'approver', 'verifier'];

const RE_ID = /^gp1:sha256:[0-9a-f]{64}$/;
const RE_EXT_KIND = /^x-[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+\/[a-z0-9]+(?:-[a-z0-9]+)*$/;
const RE_KEY = /^ed25519:[A-Za-z0-9_-]{43}$/;
const RE_GROVE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RE_TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/;
const RE_REL = /^[a-z][a-z0-9_]{0,31}$/;
const RE_EXT_KEY = /^x-[a-z0-9][a-z0-9._/-]*$/;
const RE_SIG = /^[A-Za-z0-9_-]{86}$/;
const RE_DIGEST = /^[A-Za-z0-9_-]{43}$/;

const isStr = (v) => typeof v === 'string' && v.length > 0;
const isInt = (v, lo, hi) => typeof v === 'number' && Number.isInteger(v) && v >= lo && v <= hi;
const inList = (v, list) => typeof v === 'string' && list.includes(v);

export function isTimestamp(v) {
  if (typeof v !== 'string') return false;
  const m = RE_TIME.exec(v);
  if (!m) return false;
  const [y, mo, d, h, mi, s] = m.slice(1).map(Number);
  if (!(y >= 1970 && y <= 9999 && mo >= 1 && mo <= 12 && h <= 23 && mi <= 59 && s <= 59)) return false;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  return d >= 1 && d <= dim;
}
export const isKey = (v) => typeof v === 'string' && RE_KEY.test(v) && b64uIs(v.slice(8), 32);
export const isId = (v) => typeof v === 'string' && RE_ID.test(v);

function closed(v, path, required, optional = []) {
  if (!isObj(v)) throw new GPError('E_SCHEMA', path, 'expected object');
  for (const k of Object.keys(v)) {
    if (!required.includes(k) && !optional.includes(k)) throw new GPError('E_SCHEMA_UNKNOWN_KEY', path + '/' + ptrEscape(k), 'unknown member');
  }
  for (const k of required) if (!has(v, k)) throw new GPError('E_SCHEMA_MISSING', path + '/' + k, 'missing member');
}

const en = (...vals) => (v) => inList(v, vals);
const any = () => true;
const matchTags = (v) => Array.isArray(v) && v.length >= 1 && v.length <= 256
  && v.every((t) => typeof t === 'string' && RE_DIGEST.test(t) && b64uIs(t, 32)) && new Set(v).size === v.length;

// Schemas are Maps so that member names like "constructor" are never found
// on Object.prototype.
const S = (required, optional, neverWithheld = []) => ({
  required: new Map(Object.entries(required)), optional: new Map(Object.entries(optional)), neverWithheld,
});
export const BODY_SCHEMAS = new Map(Object.entries({
  decision: S({ title: isStr, statement: isStr }, { rationale: isStr, status: en('proposed', 'adopted', 'rejected') }),
  pin: S({ title: isStr }, { capture: isStr, source: isStr, captured_at: isTimestamp }),
  evidence: S({ tier: en('contract', 'probe', 'field'), claim: isStr },
    { predicate: isStr, method: isStr, data: any, observed_at: isTimestamp }),
  receipt: S({ verdict: en('falsified_in_validation', 'survived_validation', 'inconclusive') }, { summary: isStr, notes: isStr }),
  intent: S({ action: en('config', 'erase', 'publish', 'act'), summary: isStr }, { detail: any, match_tags: matchTags }, ['match_tags']),
  approval: S({ decision: en('approve', 'reject') }, { note: isStr }),
  revoke: S({ reason: en('superseded', 'mistaken', 'key_compromise') }, { note: isStr }),
  key: S({ op: en('enroll', 'rotate', 'retire'), key: isKey, role: en(...ROLES) }, { note: isStr }),
}));
const REQUIRED_REF = new Map([['receipt', 'verifies'], ['approval', 'approves'], ['revoke', 'revokes']]);

export const isKind = (k) => typeof k === 'string' && (CORE_KINDS.includes(k) || RE_EXT_KIND.test(k));

// --------------------------------------------------------------------------
// _sd structure
// --------------------------------------------------------------------------

export function* iterSd(body, path = '/body') {
  if (isObj(body)) {
    if (has(body, '_sd')) yield [path, body];
    for (const k of sortKeys(Object.keys(body))) {
      if (k !== '_sd') yield* iterSd(body[k], path + '/' + ptrEscape(k));
    }
  } else if (Array.isArray(body)) {
    for (let i = 0; i < body.length; i++) yield* iterSd(body[i], path + '/' + i);
  }
}

function checkSdStructure(body) {
  const seen = new Set();
  let found = false;
  for (const [path, o] of iterSd(body)) {
    found = true;
    const arr = o._sd;
    const p = path + '/_sd';
    if (!Array.isArray(arr) || arr.length === 0) throw new GPError('E_SD_FORMAT', p, '_sd must be a non-empty array');
    for (const d of arr) {
      if (!(typeof d === 'string' && RE_DIGEST.test(d) && b64uIs(d, 32))) throw new GPError('E_SD_FORMAT', p, 'bad digest');
    }
    for (const d of arr) {
      if (seen.has(d)) throw new GPError('E_SD_DUPLICATE_DIGEST', p, 'duplicate digest');
      seen.add(d);
    }
    for (let i = 1; i < arr.length; i++) {
      if (!(arr[i - 1] < arr[i])) throw new GPError('E_SD_UNSORTED', p, '_sd must be sorted ascending');
    }
    if (arr.length % 4 !== 0) throw new GPError('E_SD_PADDING', p, '_sd length must be a multiple of 4');
  }
  return found;
}

export function allSdDigests(body) {
  const out = [];
  for (const [, o] of iterSd(body)) out.push(...o._sd);
  return out.sort();
}

// --------------------------------------------------------------------------
// Structural validation
// --------------------------------------------------------------------------

export function validateStructure(p) {
  if (!isObj(p)) throw new GPError('E_SCHEMA_TYPE', '', 'packet must be a JSON object');
  const bad = firstNonNfc(p);
  if (bad !== null) throw new GPError('E_NFC', bad, 'string is not NFC-normalized');
  if (jcsBytes(p).length > MAX_PACKET_BYTES) throw new GPError('E_SIZE', '', 'canonical packet exceeds 65536 bytes');
  closed(p, '', TOP_REQUIRED, TOP_OPTIONAL);
  if (p.gp !== GP) throw new GPError('E_GP_VERSION', '/gp', 'unsupported protocol version');
  if (!isId(p.id)) throw new GPError('E_SCHEMA', '/id', 'malformed id');
  if (typeof p.kind !== 'string') throw new GPError('E_SCHEMA', '/kind', 'kind must be a string');
  if (!isKind(p.kind)) throw new GPError('E_KIND_UNKNOWN', '/kind', 'unknown kind');
  closed(p.issuer, '/issuer', ['key', 'role']);
  if (!isKey(p.issuer.key)) throw new GPError('E_SCHEMA', '/issuer/key', 'malformed key');
  if (!inList(p.issuer.role, ROLES)) throw new GPError('E_SCHEMA', '/issuer/role', 'unknown role');
  closed(p.audience, '/audience', ['grove', 'ring']);
  if (!(typeof p.audience.grove === 'string' && RE_GROVE.test(p.audience.grove))) throw new GPError('E_SCHEMA', '/audience/grove', 'malformed grove');
  if (!isInt(p.audience.ring, 0, 3)) throw new GPError('E_SCHEMA', '/audience/ring', 'ring must be integer 0..3');
  if (!isTimestamp(p.issued_at)) throw new GPError('E_TIME_FORMAT', '/issued_at', 'bad issued_at');
  closed(p.chain, '/chain', ['seq', 'prev']);
  const { seq, prev } = p.chain;
  if (!isInt(seq, 0, MAX_SAFE)) throw new GPError('E_SCHEMA', '/chain/seq', 'seq must be a non-negative integer');
  if (!(prev === null || isId(prev))) throw new GPError('E_SCHEMA', '/chain/prev', 'prev must be null or a packet id');
  if ((seq === 0) !== (prev === null)) throw new GPError('E_CHAIN_GENESIS', '/chain', 'prev is null iff seq is 0');
  if (has(p, 'refs')) {
    const refs = p.refs;
    if (!Array.isArray(refs) || refs.length < 1 || refs.length > 64) throw new GPError('E_SCHEMA', '/refs', 'refs must have 1..64 entries');
    const seen = new Set();
    refs.forEach((r, i) => {
      closed(r, `/refs/${i}`, ['rel', 'id']);
      if (!(typeof r.rel === 'string' && RE_REL.test(r.rel))) throw new GPError('E_SCHEMA', `/refs/${i}/rel`, 'malformed rel');
      if (!isId(r.id)) throw new GPError('E_SCHEMA', `/refs/${i}/id`, 'malformed id');
      const t = r.rel + '\u0000' + r.id;
      if (seen.has(t)) throw new GPError('E_REFS_DUPLICATE', `/refs/${i}`, 'duplicate ref');
      seen.add(t);
    });
  }
  if (has(p, 'sd')) {
    closed(p.sd, '/sd', ['alg']);
    if (p.sd.alg !== 'sha-256') throw new GPError('E_SD_ALG', '/sd/alg', 'unsupported sd alg');
  }
  closed(p.provenance, '/provenance', ['authored_by', 'ai_assist', 'gate']);
  const pv = p.provenance;
  if (!inList(pv.authored_by, ['human', 'agent', 'mixed'])) throw new GPError('E_SCHEMA', '/provenance/authored_by', 'bad authored_by');
  if (typeof pv.ai_assist !== 'boolean') throw new GPError('E_SCHEMA', '/provenance/ai_assist', 'ai_assist must be boolean');
  if (!inList(pv.gate, ['none', 'human_review', 'two_person'])) throw new GPError('E_SCHEMA', '/provenance/gate', 'bad gate');
  if ((pv.authored_by === 'agent' || pv.authored_by === 'mixed') && pv.ai_assist !== true) {
    throw new GPError('E_PROVENANCE_INCONSISTENT', '/provenance', 'agent/mixed authorship requires ai_assist=true');
  }
  if (has(p, 'ext')) {
    if (!isObj(p.ext)) throw new GPError('E_SCHEMA', '/ext', 'ext must be an object');
    for (const k of sortKeys(Object.keys(p.ext))) if (!RE_EXT_KEY.test(k)) throw new GPError('E_EXT_KEY', '/ext/' + ptrEscape(k), 'ext keys must match x-*');
  }
  closed(p.sig, '/sig', ['alg', 'value']);
  if (p.sig.alg !== 'Ed25519') throw new GPError('E_SIG_ALG', '/sig/alg', 'sig alg must be Ed25519');
  const sv = p.sig.value;
  if (!(typeof sv === 'string' && RE_SIG.test(sv) && b64uIs(sv, 64))) throw new GPError('E_SCHEMA', '/sig/value', 'bad sig value');
  const body = p.body;
  if (!isObj(body)) throw new GPError('E_SCHEMA', '/body', 'body must be an object');
  const hasSd = checkSdStructure(body);
  if (hasSd && !has(p, 'sd')) throw new GPError('E_SD_MISSING_ALG', '/sd', '_sd present but sd missing');
  if (!hasSd && has(p, 'sd')) throw new GPError('E_SD_UNUSED', '/sd', 'sd present but no _sd in body');
  validateBody(p.kind, body, has(p, 'refs') ? p.refs : []);
}

function validateBody(kind, body, refs) {
  const sch = BODY_SCHEMAS.get(kind);
  if (!sch) return;
  const { required: req, optional: opt } = sch;
  for (const k of Object.keys(body)) {
    if (k !== '_sd' && !req.has(k) && !opt.has(k)) throw new GPError('E_BODY_UNKNOWN_KEY', '/body/' + ptrEscape(k), 'unknown body member');
  }
  if (kind === 'evidence' && body.tier === 'contract' && !has(body, 'predicate') && has(body, '_sd')) {
    throw new GPError('E_SD_CONTRACT_PREDICATE_WITHHELD', '/body/predicate', 'contracts must not withhold predicate');
  }
  for (const k of req.keys()) if (!has(body, k)) throw new GPError('E_BODY_MISSING', '/body/' + k, 'missing required body member');
  if (kind === 'evidence' && body.tier === 'contract' && !has(body, 'predicate')) {
    throw new GPError('E_BODY_MISSING', '/body/predicate', 'contract evidence requires predicate');
  }
  if (kind === 'intent') {
    if (body.action === 'erase' && !has(body, 'match_tags')) throw new GPError('E_BODY_MISSING', '/body/match_tags', 'erase intents require match_tags');
    if (body.action !== 'erase' && has(body, 'match_tags')) throw new GPError('E_SCHEMA', '/body/match_tags', 'match_tags only on erase');
  }
  for (const k of sortKeys(Object.keys(body))) {
    if (k === '_sd') continue;
    const check = req.get(k) || opt.get(k);
    if (!check(body[k])) throw new GPError('E_SCHEMA', '/body/' + ptrEscape(k), 'invalid body member value');
  }
  const rel = REQUIRED_REF.get(kind);
  if (rel !== undefined && refs.filter((r) => r.rel === rel).length !== 1) {
    throw new GPError('E_REFS_REQUIRED', '/refs', `kind ${kind} requires exactly one '${rel}' ref`);
  }
}

// --------------------------------------------------------------------------
// ID + signature
// --------------------------------------------------------------------------

export function bodyOf(p) {
  const o = obj();
  for (const k of Object.keys(p)) if (k !== 'id' && k !== 'sig') o[k] = p[k];
  return o;
}
export const digestOf = (p) => ed.sha256(jcsBytes(bodyOf(p)));
export const idFromDigest = (d) => 'gp1:sha256:' + Buffer.from(d).toString('hex');
export const sigMessage = (d) => Buffer.concat([SIG_DOMAIN, d]);
export const keyBytes = (k) => b64uDecode(k.slice('ed25519:'.length));
export const keyString = (pub) => 'ed25519:' + b64uEncode(pub);

export function signPacket(unsigned, seed, validate = true) {
  const p = bodyOf(clone(unsigned));
  const d = digestOf(p);
  p.id = idFromDigest(d);
  const sig = obj();
  sig.alg = 'Ed25519';
  sig.value = b64uEncode(ed.sign(seed, sigMessage(d)));
  p.sig = sig;
  if (validate) validateStructure(p);
  return p;
}

export function signTrace(unsigned, seed) {
  const u = bodyOf(clone(unsigned));
  const d = digestOf(u);
  const signed = signPacket(unsigned, seed);
  return {
    canonical_body: jcs(u), digest: Buffer.from(d).toString('hex'), msg: sigMessage(d).toString('hex'),
    id: signed.id, sig: signed.sig.value, packet_jcs: jcs(signed),
  };
}

// --------------------------------------------------------------------------
// Selective disclosure
// --------------------------------------------------------------------------

export function makeDisclosure(salt16, name, value) {
  if (salt16.length !== 16) throw new GPError('E_SD_DISCLOSURE_FORMAT', '', 'salt must be 16 bytes');
  return b64uEncode(jcsBytes([b64uEncode(salt16), name, value]));
}
export const disclosureDigest = (d) => b64uEncode(ed.sha256(Buffer.from(d, 'ascii')));
export const randomDecoy = () => b64uEncode(ed.sha256(ed.randomBytes(32)));

export function redact(body0, pointers, { salts = null, decoys = null } = {}) {
  const body = clone(body0);
  const disclosures = [];
  const perObj = new Map();
  pointers.forEach((ptr, i) => {
    const segs = ptrSplit(ptr);
    if (segs.length === 0) throw new GPError('E_POINTER', ptr, 'cannot redact the body itself');
    let parent = body;
    for (const sgm of segs.slice(0, -1)) parent = Array.isArray(parent) ? parent[Number(sgm)] : parent[sgm];
    const name = segs[segs.length - 1];
    if (!isObj(parent) || !has(parent, name) || name === '_sd') throw new GPError('E_POINTER', ptr, 'pointer must name an object member');
    const salt = salts ? salts[i] : ed.randomBytes(16);
    const value = parent[name];
    delete parent[name];
    const disc = makeDisclosure(salt, name, value);
    disclosures.push(disc);
    const objptr = ptr.split('/').slice(0, -1).join('/');
    if (!perObj.has(objptr)) perObj.set(objptr, [parent, []]);
    perObj.get(objptr)[1].push(disclosureDigest(disc));
  });
  let di = 0;
  for (const objptr of sortKeys(perObj.keys())) {
    const [parent, digs] = perObj.get(objptr);
    const all = [...(has(parent, '_sd') ? parent._sd : []), ...digs];
    while (all.length % 4 !== 0) all.push(decoys ? decoys[di++] : randomDecoy());
    parent._sd = all.sort();
  }
  return [body, disclosures];
}

function locateDigest(body, dg) {
  for (const [path, o] of iterSd(body)) if (o._sd.includes(dg)) return [path, o];
  return [null, null];
}

export function verifyDisclosures(p, disclosures) {
  const kind = p.kind;
  const body = p.body;
  const seenDigests = new Set();
  const namesByObj = new Map();
  const out = obj();
  disclosures.forEach((disc, idx) => {
    const where = `/disclosures/${idx}`;
    if (typeof disc !== 'string') throw new GPError('E_SD_DISCLOSURE_FORMAT', where, 'disclosure must be a string');
    let raw;
    try { raw = b64uDecode(disc); } catch { throw new GPError('E_SD_DISCLOSURE_FORMAT', where, 'not canonical base64url'); }
    let arr;
    try { arr = parseJsonBytes(raw); } catch { throw new GPError('E_SD_DISCLOSURE_FORMAT', where, 'not strict JSON'); }
    if (!(Array.isArray(arr) && arr.length === 3 && typeof arr[0] === 'string' && b64uIs(arr[0], 16)
      && typeof arr[1] === 'string' && arr[1] !== '' && arr[1] !== '_sd')) {
      throw new GPError('E_SD_DISCLOSURE_FORMAT', where, 'disclosure must be [salt16, name, value]');
    }
    if (firstNonNfc(arr) !== null) throw new GPError('E_NFC', where, 'disclosure contains non-NFC text');
    if (!jcsBytes(arr).equals(raw)) throw new GPError('E_SD_DISCLOSURE_NONCANONICAL', where, 'disclosure JSON is not JCS-canonical');
    const dg = disclosureDigest(disc);
    if (seenDigests.has(dg)) throw new GPError('E_SD_DUPLICATE_DISCLOSURE', where, 'disclosure supplied twice');
    seenDigests.add(dg);
    const [objpath, o] = locateDigest(body, dg);
    if (o === null) throw new GPError('E_SD_DISCLOSURE_UNMATCHED', where, 'digest not present in any _sd');
    const [name, value] = [arr[1], arr[2]];
    if (!namesByObj.has(objpath)) namesByObj.set(objpath, new Set());
    const names = namesByObj.get(objpath);
    if (has(o, name) || names.has(name)) throw new GPError('E_SD_NAME_COLLISION', where, 'disclosed name collides');
    names.add(name);
    if (objpath === '/body' && BODY_SCHEMAS.has(kind)) {
      const sch = BODY_SCHEMAS.get(kind);
      if (kind === 'evidence' && name === 'predicate' && body.tier === 'contract') {
        throw new GPError('E_SD_CONTRACT_PREDICATE_WITHHELD', where, 'contracts must not withhold predicate');
      }
      if (!sch.optional.has(name) || sch.neverWithheld.includes(name)) throw new GPError('E_SD_FORBIDDEN_MEMBER', where, 'member may not be withheld');
      if (!sch.optional.get(name)(value)) throw new GPError('E_SCHEMA', where, 'disclosed value invalid for member');
    }
    out[objpath + '/' + ptrEscape(name)] = value;
  });
  return out;
}

// --------------------------------------------------------------------------
// pin rule
// --------------------------------------------------------------------------

function* strings(v) {
  if (typeof v === 'string') yield v;
  else if (Array.isArray(v)) for (const x of v) yield* strings(x);
  else if (isObj(v)) {
    for (const k of Object.keys(v)) {
      if (k === '_sd') continue;
      yield k;
      yield* strings(v[k]);
    }
  }
}
export { strings };

function checkPinCapture(p, disclosed) {
  if (p.kind !== 'pin') return;
  const cap = has(p.body, 'capture') ? p.body.capture : disclosed['/body/capture'];
  if (typeof cap !== 'string') return;
  const h = ed.sha256(Buffer.from(cap, 'utf8'));
  const hex = h.toString('hex');
  const b64 = b64uEncode(h);
  const pool = [...strings(p.body), ...strings(has(p, 'ext') ? p.ext : obj())];
  for (const k of Object.keys(disclosed)) if (k !== '/body/capture') pool.push(...strings(disclosed[k]));
  for (const s of pool) {
    if (s.toLowerCase().includes(hex) || s.includes(b64)) throw new GPError('E_PIN_CAPTURE_HASH', '/body', 'pin carries an unsalted hash of its capture');
  }
}

// --------------------------------------------------------------------------
// Full verification
// --------------------------------------------------------------------------

export function verifyObject(p, disclosures = []) {
  validateStructure(p);
  const d = digestOf(p);
  if (idFromDigest(d) !== p.id) throw new GPError('E_ID_MISMATCH', '/id', 'id does not match canonical body');
  ed.verify(keyBytes(p.issuer.key), sigMessage(d), b64uDecode(p.sig.value));
  const disclosed = verifyDisclosures(p, disclosures || []);
  checkPinCapture(p, disclosed);
  return { ok: true, id: p.id, kind: p.kind, disclosed };
}

export function verify(text, disclosures) {
  const p = parseJson(text);
  const r = verifyObject(p, disclosures);
  r.packet = p;
  return r;
}

export function tryVerify(text, disclosures) {
  try {
    const r = verify(text, disclosures);
    return { ok: true, id: r.id, disclosed: r.disclosed, packet: r.packet };
  } catch (e) {
    if (e instanceof GPError) return { ok: false, error: e.code, path: e.path };
    throw e;
  }
}
