// SPDX-License-Identifier: Apache-2.0
// grove-packet.v1 (Draft 0.2) core for the v1.2 Conformance Delta Pack.
// Node 18+ built-ins only. Self-contained: carries the v1.1 core (strict JSON,
// JCS, Ed25519 via node:crypto behind the RFC-0001 section 4.7 pre-checks,
// Intake engine) and adds fork quarantine and resend acks, gp-pred-v1,
// Vault AEAD_AES_256_GCM records (node:crypto) and RFC 9162 Merkle proofs
// with keeper co-signed Ring 2 checkpoints. Results match the Python
// reference byte for byte. Source is ASCII only.
import crypto from 'node:crypto';

export const SAFE_INT = 9007199254740991;
const GP = 'grove-packet.v1';
const PREFIX_SIG = Buffer.from('grove-packet.v1/sig\n', 'ascii');
const PREFIX_GENESIS = Buffer.from('grove-packet.v1/genesis\n', 'ascii');
const PREFIX_LOG = Buffer.from('grove-packet.v1/log\n', 'ascii');
const PREFIX_EPOCH = Buffer.from('grove-packet.v1/epoch\n', 'ascii');
const PREFIX_VAULT = Buffer.from('grove-packet.v1/vault\n', 'ascii');
const PREFIX_CHECKPOINT = Buffer.from('grove-packet.v1/checkpoint\n', 'ascii');
const PREFIX_DRBG = Buffer.from('grove-packet.v1/test-drbg\n', 'ascii');
export { PREFIX_SIG, PREFIX_VAULT };
const MAX_PACKET = 65536;
const ROLES = ['approver', 'keeper', 'steward', 'verifier'];
const CORE_KINDS = ['approval', 'decision', 'evidence', 'intent', 'key', 'pin', 'receipt', 'revoke'];

export class GPError extends Error {
  constructor(code, detail = '', ack = null) {
    super(code + (detail ? ': ' + detail : ''));
    this.code = code;
    this.detail = detail;
    this.ack = ack; // set for an identical resend: the original log entry
  }
}
const fail = (code, detail) => { throw new GPError(code, detail); };
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isStr = (v) => typeof v === 'string';
const isInt = (v) => typeof v === 'number' && Number.isInteger(v);
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const sortedEq = (a) => { const s = [...a].sort(); return s.every((x, i) => x === a[i]); };

// ---------------------------------------------------------------- base64url
const B64 = /^[A-Za-z0-9_-]*$/;
export const b64e = (b) => Buffer.from(b).toString('base64url');
export function b64d(s, code = 'E_B64') {
  if (!isStr(s) || !B64.test(s) || s.length % 4 === 1) fail(code, 'non-canonical base64url');
  const b = Buffer.from(s, 'base64url');
  if (b64e(b) !== s) fail(code, 'non-canonical base64url');
  return b;
}
export const sha256 = (b) => crypto.createHash('sha256').update(b).digest();

// ---------------------------------------------------------------- strict JSON
function normNumber(v) {
  if (!Number.isFinite(v)) fail('E_JSON_NUMBER', 'non-finite');
  if (Number.isInteger(v)) {
    if (Math.abs(v) > SAFE_INT) fail('E_JSON_NUMBER', 'integer beyond 2^53-1');
    return v === 0 ? 0 : v;
  }
  return v;
}
function hasLoneSurrogate(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (n >= 0xdc00 && n <= 0xdfff) { i++; continue; }
      return true;
    }
    if (c >= 0xdc00 && c <= 0xdfff) return true;
  }
  return false;
}
function checkStr(s) {
  if (hasLoneSurrogate(s)) fail('E_JSON_SURROGATE');
  if (s.normalize('NFC') !== s) fail('E_JSON_NFC');
}
function setKey(o, k, v) {
  if (k === '__proto__') Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
  else o[k] = v;
}
export function validateValue(v) {
  if (Array.isArray(v)) return v.map(validateValue);
  if (isObj(v)) {
    const out = {};
    for (const k of Object.keys(v)) { checkStr(k); setKey(out, k, validateValue(v[k])); }
    return out;
  }
  if (isStr(v)) { checkStr(v); return v; }
  if (v === null || typeof v === 'boolean') return v;
  if (typeof v === 'number') return normNumber(v);
  fail('E_JSON');
}

const NUM = /-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;
class Parser {
  constructor(t) { this.t = t; this.i = 0; }
  ws() { while (this.i < this.t.length && ' \t\n\r'.includes(this.t[this.i])) this.i++; }
  value() {
    this.ws();
    const c = this.t[this.i];
    if (c === '{') return this.object();
    if (c === '[') return this.array();
    if (c === '"') return this.string();
    if (this.t.startsWith('true', this.i)) { this.i += 4; return true; }
    if (this.t.startsWith('false', this.i)) { this.i += 5; return false; }
    if (this.t.startsWith('null', this.i)) { this.i += 4; return null; }
    for (const w of ['NaN', 'Infinity', '-Infinity']) if (this.t.startsWith(w, this.i)) fail('E_JSON_NUMBER', 'non-finite');
    NUM.lastIndex = this.i;
    const m = NUM.exec(this.t);
    if (!m) fail('E_JSON', 'unexpected token at ' + this.i);
    this.i += m[0].length;
    return normNumber(Number(m[0]));
  }
  object() {
    this.i++;
    const o = {};
    const seen = new Set();
    this.ws();
    if (this.t[this.i] === '}') { this.i++; return o; }
    for (;;) {
      this.ws();
      if (this.t[this.i] !== '"') fail('E_JSON', 'key expected');
      const k = this.string();
      if (seen.has(k)) fail('E_JSON_DUP');
      seen.add(k);
      this.ws();
      if (this.t[this.i] !== ':') fail('E_JSON', 'colon expected');
      this.i++;
      setKey(o, k, this.value());
      this.ws();
      if (this.t[this.i] === ',') { this.i++; continue; }
      if (this.t[this.i] === '}') { this.i++; return o; }
      fail('E_JSON', 'object');
    }
  }
  array() {
    this.i++;
    const a = [];
    this.ws();
    if (this.t[this.i] === ']') { this.i++; return a; }
    for (;;) {
      a.push(this.value());
      this.ws();
      if (this.t[this.i] === ',') { this.i++; continue; }
      if (this.t[this.i] === ']') { this.i++; return a; }
      fail('E_JSON', 'array');
    }
  }
  string() {
    this.i++;
    let out = '';
    for (;;) {
      if (this.i >= this.t.length) fail('E_JSON', 'unterminated string');
      const c = this.t[this.i];
      const code = c.charCodeAt(0);
      if (c === '"') { this.i++; return out; }
      if (code < 0x20) fail('E_JSON', 'raw control character');
      if (c === '\\') {
        const e = this.t[this.i + 1];
        const simple = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
        if (e !== undefined && has(simple, e)) { out += simple[e]; this.i += 2; continue; }
        if (e === 'u') {
          const h = this.t.slice(this.i + 2, this.i + 6);
          if (!/^[0-9A-Fa-f]{4}$/.test(h)) fail('E_JSON', 'bad \\u escape');
          out += String.fromCharCode(parseInt(h, 16));
          this.i += 6;
          continue;
        }
        fail('E_JSON', 'bad escape');
      }
      out += c;
      this.i++;
    }
  }
}
export function parseJson(data) {
  let text = data;
  if (typeof data !== 'string') {
    try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data); } catch { fail('E_JSON', 'invalid UTF-8'); }
  }
  const p = new Parser(text);
  const v = p.value();
  p.ws();
  if (p.i !== text.length) fail('E_JSON', 'trailing data');
  return validateValue(v);
}

// ---------------------------------------------------------------- JCS (RFC 8785)
function jcsInner(v) {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) fail('E_JSON_NUMBER');
    if (Number.isInteger(v) && Math.abs(v) > SAFE_INT) fail('E_JSON_NUMBER');
    return String(v);
  }
  if (isStr(v)) return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(jcsInner).join(',') + ']';
  if (isObj(v)) return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + jcsInner(v[k])).join(',') + '}';
  fail('E_JSON', 'unsupported type');
}
export const jcs = (v) => Buffer.from(jcsInner(v), 'utf8');

// ---------------------------------------------------------------- time
const TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/;
export function checkTime(s) {
  const m = isStr(s) ? TIME.exec(s) : null;
  if (!m) fail('E_TIME');
  const [y, mo, d, h, mi, se] = m.slice(1).map(Number);
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (y < 1 || mo < 1 || mo > 12 || d < 1 || d > dim[mo - 1] || h > 23 || mi > 59 || se > 59) fail('E_TIME');
  return s;
}

// ---------------------------------------------------------------- Ed25519 strict pre-checks
const P = 2n ** 255n - 19n;
export const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const md = (a) => { a %= P; return a < 0n ? a + P : a; };
function pw(b, e) { let r = 1n; b = md(b); while (e > 0n) { if (e & 1n) r = r * b % P; b = b * b % P; e >>= 1n; } return r; }
const Dc = md(-121665n * pw(121666n, P - 2n));
const SQRT_M1 = pw(2n, (P - 1n) / 4n);
function recoverX(y, sign) {
  const x2 = md((y * y - 1n) * pw(Dc * y * y + 1n, P - 2n));
  if (x2 === 0n) return sign ? null : 0n;
  let x = pw(x2, (P + 3n) / 8n);
  if (md(x * x - x2) !== 0n) x = x * SQRT_M1 % P;
  if (md(x * x - x2) !== 0n) return null;
  if (Number(x & 1n) !== sign) x = P - x;
  return x;
}
function padd(p, q) {
  const a = md((p[1] - p[0]) * (q[1] - q[0]));
  const b = md((p[1] + p[0]) * (q[1] + q[0]));
  const c = md(2n * p[3] * q[3] * Dc);
  const d = md(2n * p[2] * q[2]);
  const e = b - a, f = d - c, g = d + c, h = b + a;
  return [md(e * f), md(g * h), md(f * g), md(e * h)];
}
const leInt = (b) => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };
export function decodePointStrict(b) {
  if (b.length !== 32) fail('E_KEY_ENCODING');
  const n = leInt(b);
  const sign = Number(n >> 255n);
  const y = n & ((1n << 255n) - 1n);
  if (y >= P) fail('E_KEY_INVALID', 'non-canonical y');
  const x = recoverX(y, sign);
  if (x === null) fail('E_KEY_INVALID', 'not on curve / non-canonical');
  let pt = [x, y, 1n, md(x * y)];
  for (let i = 0; i < 3; i++) pt = padd(pt, pt);
  if (pt[0] === 0n && md(pt[1] - pt[2]) === 0n) fail('E_KEY_SMALL_ORDER');
}
const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const privKey = (seed) => crypto.createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: 'der', type: 'pkcs8' });
export function edPublic(seed) {
  if (seed.length !== 32) fail('E_KEY_ENCODING');
  return crypto.createPublicKey(privKey(seed)).export({ format: 'der', type: 'spki' }).subarray(-32);
}
export function edSign(seed, msg) {
  if (seed.length !== 32) fail('E_KEY_ENCODING');
  return crypto.sign(null, msg, privKey(seed));
}
export function edVerify(pub, msg, sig) {
  decodePointStrict(pub);
  if (sig.length !== 64) fail('E_SIG_ENCODING');
  if (leInt(sig.subarray(32)) >= L) fail('E_SIG_MALLEABLE');
  const key = crypto.createPublicKey({ key: Buffer.concat([SPKI, pub]), format: 'der', type: 'spki' });
  if (!crypto.verify(null, msg, key, sig)) fail('E_SIG');
}

// ---------------------------------------------------------------- keys, packets
export function parseKey(s) {
  if (!isStr(s) || !s.startsWith('ed25519:')) fail('E_KEY_ENCODING');
  const b = b64d(s.slice(8), 'E_KEY_ENCODING');
  if (b.length !== 32) fail('E_KEY_ENCODING');
  return b;
}
export const keyStr = (pub) => 'ed25519:' + b64e(pub);
export function checkKey(s) { const pub = parseKey(s); decodePointStrict(pub); return pub; }
const without = (o, ks) => { const q = {}; for (const k of Object.keys(o)) if (!ks.includes(k)) setKey(q, k, o[k]); return q; };
export const packetDigest = (p) => sha256(jcs(without(p, ['id', 'sig'])));
export const packetId = (p) => 'gp1:sha256:' + packetDigest(p).toString('hex');
export function signPacket(p, seed) {
  const q = without(p, ['id', 'sig']);
  q.issuer = Object.assign({}, isObj(q.issuer) ? q.issuer : {});
  q.issuer.key = keyStr(edPublic(seed));
  const d = packetDigest(q);
  q.id = 'gp1:sha256:' + d.toString('hex');
  q.sig = { alg: 'Ed25519', value: b64e(edSign(seed, Buffer.concat([PREFIX_SIG, d]))) };
  return q;
}
function closed(o, allowed, required, code = 'E_SCHEMA') {
  if (!isObj(o)) fail(code, 'object expected');
  for (const k of Object.keys(o)) if (!allowed.includes(k)) fail(code, 'unknown member ' + k);
  for (const k of required) if (!has(o, k)) fail(code, 'missing member ' + k);
}
const cpLen = (s) => [...s].length; // code points, as Python len()
const isId = (s) => isStr(s) && s.length > 0 && cpLen(s) <= 64;
function checkSd(v) {
  if (isObj(v)) {
    if (has(v, '_sd')) {
      const sd = v._sd;
      if (!Array.isArray(sd) || sd.length === 0 || sd.length % 4) fail('E_SCHEMA', '_sd size');
      for (const x of sd) if (b64d(x, 'E_SCHEMA').length !== 32) fail('E_SCHEMA', '_sd digest');
      if (!sortedEq(sd) || new Set(sd).size !== sd.length) fail('E_SCHEMA', '_sd order');
    }
    for (const k of Object.keys(v)) checkSd(v[k]);
  } else if (Array.isArray(v)) v.forEach(checkSd);
}
function collectSd(v, acc) {
  if (isObj(v)) {
    if (Array.isArray(v._sd) && has(v, '_sd')) for (const x of v._sd) acc.add(x);
    for (const k of Object.keys(v)) collectSd(v[k], acc);
  } else if (Array.isArray(v)) v.forEach((x) => collectSd(x, acc));
  return acc;
}
const TOP_ALLOWED = ['gp', 'id', 'kind', 'issuer', 'audience', 'issued_at', 'chain', 'refs', 'body', 'sd', 'provenance', 'ext', 'sig'];
const TOP_REQUIRED = ['gp', 'id', 'kind', 'issuer', 'audience', 'issued_at', 'chain', 'body', 'provenance', 'sig'];
const XKIND = /^x-[a-z0-9.-]+\/[a-z0-9._-]+$/;
function checkRoles(r) {
  if (!Array.isArray(r) || r.length === 0 || r.some((x) => !ROLES.includes(x)) || !sortedEq(r) || new Set(r).size !== r.length) fail('E_SCHEMA', 'roles');
}
export function checkSchema(p) {
  if (!isObj(p)) fail('E_SCHEMA');
  if (jcs(p).length > MAX_PACKET) fail('E_SIZE');
  const iss = p.issuer;
  if (isObj(iss) && has(iss, 'role')) fail('E_ROLE_UNENROLLED', 'self-asserted issuer.role');
  closed(p, TOP_ALLOWED, TOP_REQUIRED);
  if (p.gp !== GP) fail('E_SCHEMA', 'gp');
  if (!isStr(p.kind) || !(CORE_KINDS.includes(p.kind) || XKIND.test(p.kind))) fail('E_SCHEMA', 'kind');
  closed(iss, ['key'], ['key']);
  closed(p.audience, ['grove', 'ring', 'epoch'], ['grove', 'ring', 'epoch']);
  closed(p.chain, ['seq', 'prev'], ['seq', 'prev']);
  if (!isInt(p.chain.seq) || p.chain.seq < 0 || !(p.chain.prev === null || isStr(p.chain.prev))) fail('E_SCHEMA', 'chain');
  closed(p.sig, ['alg', 'value'], ['alg', 'value']);
  checkTime(p.issued_at);
  if (!isObj(p.provenance) || !isObj(p.body)) fail('E_SCHEMA');
  if (has(p, 'refs')) {
    if (!Array.isArray(p.refs)) fail('E_SCHEMA');
    for (const r of p.refs) closed(r, ['rel', 'id'], ['rel', 'id']);
  }
  if (has(p, 'ext') && (!isObj(p.ext) || Object.keys(p.ext).some((k) => !k.startsWith('x-')))) fail('E_SCHEMA', 'ext');
  checkSd(p.body);
  if (collectSd(p.body, new Set()).size && !(isObj(p.sd) && Object.keys(p.sd).length === 1 && p.sd.alg === 'sha-256')) fail('E_SCHEMA', 'sd');
  checkBody(p.kind, p.body);
}
function checkBody(kind, b) {
  if (kind === 'key') {
    const op = b.op;
    if (op === 'enroll') {
      const ks = ['op', 'member_id', 'device_id', 'key', 'roles', 'effective_at'];
      closed(b, ks, ks);
      checkRoles(b.roles);
      if (!isId(b.member_id) || !isId(b.device_id)) fail('E_SCHEMA', 'ids');
      parseKey(b.key);
    } else if (op === 'retire') {
      const ks = ['op', 'key', 'reason', 'effective_at'];
      closed(b, ks, ks);
      if (!['retired', 'key_compromise'].includes(b.reason)) fail('E_SCHEMA', 'reason');
      parseKey(b.key);
    } else if (op === 'rotate') {
      const ks = ['op', 'key', 'new_key', 'effective_at'];
      closed(b, ks, ks);
      parseKey(b.key);
      parseKey(b.new_key);
    } else fail('E_SCHEMA', 'key op');
    if (!isInt(b.effective_at) || b.effective_at < 0) fail('E_SCHEMA', 'effective_at');
  } else if (kind === 'intent') {
    closed(b, ['hand', 'op', 'target', 'expect', 'to', 'because'], ['hand', 'op', 'target']);
    if (!isStr(b.hand) || !isStr(b.op) || !isObj(b.target)) fail('E_SCHEMA', 'intent');
  } else if (kind === 'approval') {
    closed(b, ['intent', 'guards', 'side_effects', 'outcome'], ['intent', 'outcome']);
    if (!isStr(b.intent) || !['approve', 'abort'].includes(b.outcome)) fail('E_SCHEMA', 'approval');
  } else if (kind === 'evidence') {
    if (!['contract', 'probe', 'field'].includes(b.tier)) fail('E_SCHEMA', 'tier');
    if (b.tier === 'field') for (const k of ['source', 'entity', 'key', 'field']) if (!isStr(b[k])) fail('E_SCHEMA', 'field evidence');
  } else if (kind === 'receipt') {
    if (!isStr(b.claim) || !['falsified_in_validation', 'survived_validation', 'inconclusive'].includes(b.verdict)) fail('E_SCHEMA', 'receipt');
  }
}
export function verifyPacketCrypto(p) {
  if (p.sig.alg !== 'Ed25519') fail('E_SIG_ALG');
  const d = packetDigest(p);
  if (p.id !== 'gp1:sha256:' + d.toString('hex')) fail('E_ID');
  const pub = parseKey(p.issuer.key);
  decodePointStrict(pub);
  const sig = b64d(p.sig.value, 'E_SIG_ENCODING');
  if (sig.length !== 64) fail('E_SIG_ENCODING');
  edVerify(pub, Buffer.concat([PREFIX_SIG, d]), sig);
  return pub;
}

// ---------------------------------------------------------------- match tags, epochs, disclosures
export function checkPointer(path) {
  if (!isStr(path) || path.includes(String.fromCharCode(0))) fail('E_MATCH_PATH');
  if (path !== '' && !path.startsWith('/')) fail('E_MATCH_PATH');
  if (/~(?![01])/.test(path)) fail('E_MATCH_PATH');
  try { checkStr(path); } catch { fail('E_MATCH_PATH'); }
  return path;
}
export function matchFrame(path, value) {
  checkPointer(path);
  return Buffer.concat([Buffer.from(path, 'utf8'), Buffer.from([0]), jcs(value)]);
}
export function matchTag(key, path, value) {
  if (key.length !== 32) fail('E_KEY_ENCODING', 'match key must be 32 bytes');
  return b64e(crypto.createHmac('sha256', key).update(matchFrame(path, value)).digest());
}
export const epochCommit = (epoch, key) => b64e(sha256(Buffer.concat([PREFIX_EPOCH, Buffer.from(epoch, 'utf8'), Buffer.from([0]), key])));
export const makeDisclosure = (salt, name, value) => b64e(jcs([b64e(salt), name, value]));
export const disclosureDigest = (disc) => b64e(sha256(Buffer.from(disc, 'ascii')));
export function openDisclosure(disc) {
  const raw = b64d(disc, 'E_DISCLOSURE');
  let v;
  try { v = parseJson(raw); } catch { fail('E_DISCLOSURE'); }
  if (!Array.isArray(v) || v.length !== 3 || !isStr(v[1]) || !jcs(v).equals(raw)) fail('E_DISCLOSURE');
  if (b64d(v[0], 'E_DISCLOSURE').length !== 16) fail('E_DISCLOSURE');
  return [v[1], v[2]];
}

// ---------------------------------------------------------------- gp-render-v1
const RESC = { 0x22: '\\"', 0x5c: '\\\\', 0x08: '\\b', 0x0c: '\\f', 0x0a: '\\n', 0x0d: '\\r', 0x09: '\\t' };
function renderEsc(s) {
  let out = '';
  for (const ch of s) {
    const o = ch.codePointAt(0);
    if (has(RESC, o)) out += RESC[o];
    else if (o < 0x20 || (o >= 0x7f && o <= 0x9f) || o === 0x2028 || o === 0x2029 ||
      (o >= 0x202a && o <= 0x202e) || (o >= 0x2066 && o <= 0x2069)) out += '\\u' + o.toString(16).padStart(4, '0');
    else out += ch;
  }
  return out;
}
const ptrSeg = (k) => k.replace(/~/g, '~0').replace(/\//g, '~1');
function renderLeaves(v, ptr, lines) {
  if (isObj(v)) {
    const ks = Object.keys(v).sort();
    if (!ks.length) lines.push(renderEsc(ptr) + ' = {}');
    for (const k of ks) {
      if (k === '_sd') lines.push(renderEsc(ptr + '/_sd') + ' = [withheld]');
      else renderLeaves(v[k], ptr + '/' + ptrSeg(k), lines);
    }
  } else if (Array.isArray(v)) {
    if (!v.length) lines.push(renderEsc(ptr) + ' = []');
    v.forEach((x, i) => renderLeaves(x, ptr + '/' + i, lines));
  } else if (isStr(v)) lines.push(renderEsc(ptr) + ' = "' + renderEsc(v) + '"');
  else lines.push(renderEsc(ptr) + ' = ' + jcs(v).toString('utf8'));
}
export function render(p) {
  if (!isObj(p) || !isStr(p.id) || !isStr(p.kind)) fail('E_SCHEMA', 'render needs id and kind');
  const lines = ['<<<gp-render-v1 id=' + renderEsc(p.id) + ' kind=' + renderEsc(p.kind)];
  renderLeaves(without(p, ['id', 'sig']), '', lines);
  lines.push('>>>');
  return Buffer.from(lines.join('\n') + '\n', 'utf8');
}

// ---------------------------------------------------------------- genesis
const GEN_ALLOWED = ['gp_genesis', 'name', 'ring', 'created_at', 'kinds', 'members', 'keeper_quorum', 'epoch', 'erasable'];
export function verifyGenesis(g0) {
  const g = validateValue(g0);
  closed(g, ['config', 'sigs'], ['config', 'sigs']);
  const cfg = g.config;
  closed(cfg, GEN_ALLOWED, GEN_ALLOWED);
  if (cfg.gp_genesis !== GP || !isInt(cfg.ring) || cfg.ring < 0 || cfg.ring > 3) fail('E_SCHEMA', 'genesis');
  checkTime(cfg.created_at);
  if (!Array.isArray(cfg.kinds) || !Array.isArray(cfg.erasable)) fail('E_SCHEMA', 'genesis lists');
  closed(cfg.epoch, ['id', 'pack', 'commit'], ['id', 'pack', 'commit']);
  if (b64d(cfg.epoch.commit, 'E_SCHEMA').length !== 32) fail('E_SCHEMA', 'commit');
  const keys = new Set(), devs = new Set(), keeperDevs = new Map();
  if (!Array.isArray(cfg.members) || !cfg.members.length) fail('E_SCHEMA', 'members');
  for (const m of cfg.members) {
    const ks = ['member_id', 'device_id', 'key', 'roles'];
    closed(m, ks, ks);
    checkRoles(m.roles);
    if (!isId(m.member_id) || !isId(m.device_id)) fail('E_SCHEMA', 'ids');
    checkKey(m.key);
    if (keys.has(m.key) || devs.has(m.device_id)) fail('E_KEY_DUPLICATE');
    keys.add(m.key); devs.add(m.device_id);
    if (m.roles.includes('keeper')) keeperDevs.set(m.key, m.member_id);
  }
  const q = cfg.keeper_quorum;
  if (!isInt(q) || q < 2 || q >= new Set(keeperDevs.values()).size) fail('E_GENESIS_QUORUM', 'quorum must be >= 2 and < distinct keeper members');
  const d = sha256(jcs(cfg));
  const signers = new Set(), seen = new Set();
  if (!Array.isArray(g.sigs)) fail('E_SCHEMA');
  for (const s of g.sigs) {
    closed(s, ['key', 'value'], ['key', 'value']);
    if (!keeperDevs.has(s.key) || seen.has(s.key)) fail('E_GENESIS_SIG', 'signer is not a listed genesis keeper');
    seen.add(s.key);
    try { edVerify(parseKey(s.key), Buffer.concat([PREFIX_GENESIS, d]), b64d(s.value, 'E_SIG_ENCODING')); } catch (e) { if (e instanceof GPError) fail('E_GENESIS_SIG'); throw e; }
    signers.add(keeperDevs.get(s.key));
  }
  if (signers.size < q) fail('E_GENESIS_QUORUM', 'too few distinct keeper members signed');
  return [cfg, d];
}
export function signGenesis(cfg, seeds) {
  const d = sha256(jcs(cfg));
  return { config: cfg, sigs: seeds.map((s) => ({ key: keyStr(edPublic(s)), value: b64e(edSign(s, Buffer.concat([PREFIX_GENESIS, d]))) })) };
}

// ---------------------------------------------------------------- Grove engine
const clone = (v) => JSON.parse(JSON.stringify(v));
const STATE_FIELDS = ['head', 'log_size', 'epoch', 'epochs', 'registry', 'chains', 'chain_ids', 'successor',
  'packet_bytes', 'entries', 'by_key', 'ids', 'intents', 'contracts', 'erasable', 'tainted', 'quarantine', 'vault'];
const binding = (member_id, device_id, roles, from) => ({ member_id, device_id, roles: [...roles], from, until: null, reason: null, compromised_from: null });

// Deterministic TEST byte source for vault data keys and nonces. Real Intakes
// MUST use a CSPRNG (RFC-0001 8.1); vectors need reproducible bytes.
export function drbgTake(vault, n) {
  let out = Buffer.alloc(0);
  while (out.length < n) {
    const c = Buffer.alloc(8);
    c.writeBigUInt64BE(BigInt(vault.drbg_counter));
    out = Buffer.concat([out, sha256(Buffer.concat([PREFIX_DRBG, b64d(vault.drbg), c]))]);
    vault.drbg_counter += 1;
  }
  return out.subarray(0, n);
}

export class Grove {
  constructor(genesis, vault = null, mode = 'intake') {
    const [cfg, d] = verifyGenesis(genesis);
    this.cfg = cfg;
    this.mode = mode;
    this.grove = 'grove:sha256:' + d.toString('hex');
    this.head = d.toString('hex');
    this.log_size = 0;
    this.epoch = cfg.epoch.id;
    this.epochs = { [this.epoch]: { commit: cfg.epoch.commit, from: 0, until: null } };
    this.registry = {};
    for (const m of cfg.members) this.registry[m.key] = binding(m.member_id, m.device_id, m.roles, 0);
    this.chains = {};
    this.chain_ids = {};
    this.successor = {};
    this.packet_bytes = {};
    this.entries = [];
    this.by_key = {};
    this.ids = [];
    this.intents = {};
    this.contracts = {};
    this.erasable = {};
    this.tainted = [];
    this.quarantine = {};
    this.vault = vault === null || vault === undefined ? null : clone(vault);
    if (mode === 'intake') this.vaultCheck(this.epoch, cfg.epoch.commit);
  }
  aead() { return this.vault !== null && has(this.vault, 'drbg'); }
  vaultCheck(epoch, commit) {
    const mk = (this.vault && this.vault.match_keys) || {};
    const k = has(mk, epoch) ? mk[epoch] : undefined;
    if (k === undefined || epochCommit(epoch, b64d(k)) !== commit) fail('E_EPOCH_KEY_MISMATCH');
  }
  vaultDisclosure(dg) {
    if (this.aead()) return vaultOpenRecord(this.vault.records[dg], has(this.vault.data_keys, dg) ? this.vault.data_keys[dg] : null);
    return this.vault.data[dg];
  }
  active(key, idx) {
    const r = has(this.registry, key) ? this.registry[key] : null;
    if (!r || idx < r.from) return null;
    if (r.until !== null && idx >= r.until) return null;
    return r;
  }
  membersWith(role, idx) {
    const s = new Set();
    for (const k of Object.keys(this.registry)) { const r = this.active(k, idx); if (r && r.roles.includes(role)) s.add(r.member_id); }
    return s;
  }
  quarantined(key) {
    for (const fk of Object.keys(this.quarantine).sort()) {
      const q = this.quarantine[fk];
      if (q.cleared_at === null && q.keys.includes(key)) return fk;
    }
    return null;
  }
  state() {
    const st = {
      v: 'gp-state-v1', grove: this.grove, log_size: this.log_size, head: this.head, epoch: this.epoch,
      epochs: this.epochs, registry: this.registry, intents: this.intents, erasable: this.erasable,
      tainted: [...this.tainted].sort(), entities: {}, discrepancies: [], claims: {},
    };
    // v1.2: present only once a fork has been recorded (v1.1 state_hash unchanged)
    if (Object.keys(this.quarantine).length) st.quarantine = this.quarantine;
    return st;
  }
  stateHash() { return sha256(jcs(this.state())).toString('hex'); }
  headBuf() { return Buffer.from(this.head, 'hex'); }
  leaves(size = null) { return this.entries.slice(0, size === null ? this.log_size : size).map((h) => Buffer.from(h, 'hex')); }
  merkleRoot(size = null) { return mth(this.leaves(size)); }

  submit(entry) {
    const snap = {};
    for (const f of STATE_FIELDS) snap[f] = clone(this[f] === undefined ? null : this[f]);
    try { return this._submit(entry); } catch (e) { Object.assign(this, snap); throw e; }
  }
  requiredRole(p, signer) {
    const kind = p.kind, b = p.body;
    if (kind === 'decision' || kind === 'pin') return ['steward'];
    if (kind === 'intent') return b.hand.startsWith('grove:') ? ['steward', 'keeper'] : ['steward'];
    if (kind === 'evidence') return b.tier === 'probe' ? ['verifier'] : ['steward'];
    if (kind === 'receipt') return ['verifier'];
    if (kind === 'approval') {
      const it = has(this.intents, b.intent) ? this.intents[b.intent] : null;
      if (!it) fail('E_REF', 'unknown intent');
      return it.hand.startsWith('grove:') ? ['keeper'] : ['approver'];
    }
    if (kind === 'key') {
      const tgt = has(this.registry, b.key) ? this.registry[b.key] : null;
      if (b.op === 'retire' && tgt && tgt.member_id === signer.member_id) return null;
      if (b.op === 'rotate' && b.key === p.issuer.key) return null;
      return ['keeper'];
    }
    return null;
  }
  _submit(entry) {
    const idx = this.log_size;
    const p = validateValue(entry.packet);
    checkSchema(p); // steps 1-2
    if (!this.cfg.kinds.includes(p.kind)) fail('E_KIND'); // step 3
    verifyPacketCrypto(p); // steps 4-5
    const key = p.issuer.key;
    const pid = p.id;
    if (has(this.packet_bytes, pid)) { // identical resend (4.9)
      if (jcs(p).toString('hex') === this.packet_bytes[pid]) {
        throw new GPError('E_CHAIN', 'identical resend: original ack returned', { log_index: this.ids.indexOf(pid), packet: pid });
      }
      fail('E_CHAIN', 'duplicate id with different signature bytes');
    }
    const r = has(this.registry, key) ? this.registry[key] : null; // step 6
    if (!r || idx < r.from) fail('E_ROLE_UNENROLLED', 'key not enrolled');
    if (r.until !== null && idx >= r.until) fail('E_KEY_REVOKED');
    if (this.quarantined(key) !== null) {
      const b = p.body;
      if (p.kind === 'key' && b.op === 'rotate' && b.key === key) fail('E_QUARANTINE_SURVIVES_ROTATE');
      fail('E_KEY_QUARANTINED');
    }
    const need = this.requiredRole(p, r);
    if (need !== null && !need.some((x) => r.roles.includes(x))) fail('E_ROLE_UNENROLLED', 'role not enrolled for this kind');
    const aud = p.audience; // step 7
    if (aud.grove !== this.grove || aud.ring !== this.cfg.ring) fail('E_AUDIENCE');
    if (aud.epoch !== this.epoch) fail('E_EPOCH_MISMATCH');
    const last = has(this.chains, key) ? this.chains[key] : null; // step 8
    const seq = p.chain.seq;
    const seen = has(this.chain_ids, key) ? this.chain_ids[key] : {};
    let forkWith = null;
    if (last !== null && seq <= last[0] && has(seen, String(seq))) forkWith = seen[String(seq)];
    else {
      const [es, ep] = last === null ? [0, null] : [last[0] + 1, last[1]];
      if (seq < es || p.chain.prev !== ep) fail('E_CHAIN');
    }
    const discs = new Map(); // step 9
    const sdAll = collectSd(p.body, new Set());
    for (const disc of entry.disclosures || []) {
      const [name, value] = openDisclosure(disc);
      const dg = disclosureDigest(disc);
      if (!sdAll.has(dg) || discs.has(dg)) fail('E_DISCLOSURE');
      discs.set(dg, [name, value, disc]);
    }
    const annot = {};
    if (forkWith !== null) this.forkOp(p, r, key, seq, forkWith, idx, entry, annot);
    else { // step 10
      const member = r.member_id;
      const b = p.body;
      if (p.kind === 'key') this.keyOp(p, b, r, idx);
      else if (p.kind === 'intent') this.intentOp(p, b, member, idx);
      else if (p.kind === 'approval') this.approvalOp(p, b, member, idx, entry, annot);
      else if (p.kind === 'evidence') {
        if (b.tier === 'contract') this.contracts[p.id] = member;
        else if (b.tier === 'field' && this.cfg.erasable.includes(b.entity + '.' + b.field)) this.erasableField(p, b, discs, idx, entry, annot);
      } else if (p.kind === 'receipt') {
        const owner = has(this.contracts, b.claim) ? this.contracts[b.claim] : null;
        if (owner === null) fail('E_REF', 'unknown contract');
        if (owner === member) fail('E_SOD_SELF_RECEIPT');
      }
      this.chains[key] = [seq, pid];
      (this.chain_ids[key] = this.chain_ids[key] || {})[String(seq)] = pid;
    }
    const rec = { log_index: idx, packet: pid, intake: annot };
    const leaf = jcs(rec);
    this.head = sha256(Buffer.concat([PREFIX_LOG, this.headBuf(), sha256(leaf)])).toString('hex');
    this.log_size = idx + 1;
    this.entries.push(leaf.toString('hex'));
    this.packet_bytes[pid] = jcs(p).toString('hex');
    (this.by_key[key] = this.by_key[key] || []).push([idx, pid]);
    this.ids.push(pid);
    return rec;
  }
  forkOp(p, r, key, seq, other, idx, entry, annot) {
    const keys = [key];
    let k = key;
    while (has(this.successor, k)) { k = this.successor[k]; keys.push(k); }
    const rec = { key, seq, with: other };
    if (this.mode === 'replay' && !(isObj((entry.intake || {}).fork) && jcs(entry.intake.fork).equals(jcs(rec)))) fail('E_INTAKE_RECORD');
    annot.fork = rec;
    this.quarantine[key] = { member_id: r.member_id, device_id: r.device_id, seq, packets: [other, p.id].sort(),
      keys: keys.sort(), from: idx, cleared_at: null, cleared_by: null };
  }
  newBinding(memberId, deviceId, ks, roles, from) {
    checkKey(ks);
    if (has(this.registry, ks)) fail('E_KEY_DUPLICATE');
    for (const x of Object.values(this.registry)) {
      if (x.device_id === deviceId && (x.member_id !== memberId || x.until === null)) fail('E_KEY_DUPLICATE', 'device_id in use');
    }
    this.registry[ks] = binding(memberId, deviceId, roles, from);
  }
  keeperQuorumOk() {
    const live = new Set();
    for (const [k, r] of Object.entries(this.registry)) {
      if (r.roles.includes('keeper') && r.until === null && this.quarantined(k) === null) live.add(r.member_id);
    }
    return live.size >= this.cfg.keeper_quorum;
  }
  keyOp(p, b, signer, idx) {
    if (b.op === 'enroll') {
      if (b.roles.includes('keeper')) fail('E_SOD_KEEPER_QUORUM', 'keeper grants need a grove:config intent');
      if (b.effective_at < idx) fail('E_SCHEMA', 'effective_at in the past');
      this.newBinding(b.member_id, b.device_id, b.key, b.roles, b.effective_at);
    } else if (b.op === 'retire') {
      const t = has(this.registry, b.key) ? this.registry[b.key] : null;
      if (!t || t.until !== null) fail('E_REF', 'no live binding for key');
      if (this.quarantined(b.key) !== null) fail('E_SOD_KEEPER_QUORUM', 'quarantine clears only by keeper_quorum approval');
      const eff = b.effective_at;
      if (b.reason === 'retired') {
        if (eff < idx) fail('E_SCHEMA', 'effective_at in the past');
        t.until = Math.max(eff, t.from); t.reason = 'retired';
      } else {
        if (eff < t.from || eff > idx) fail('E_SCHEMA', 'compromise window');
        t.until = idx + 1; t.reason = 'key_compromise'; t.compromised_from = eff;
        for (const [i, pid] of this.by_key[b.key] || []) if (eff <= i && i < idx && !this.tainted.includes(pid)) this.tainted.push(pid);
      }
      if (!this.keeperQuorumOk()) fail('E_KEEPER_QUORUM');
    } else {
      const t = has(this.registry, b.key) ? this.registry[b.key] : null;
      if (!t || t.until !== null) fail('E_REF', 'no live binding for key');
      if (this.quarantined(b.key) !== null) fail('E_QUARANTINE_SURVIVES_ROTATE');
      if (b.effective_at < idx) fail('E_SCHEMA', 'effective_at in the past');
      t.until = b.effective_at; t.reason = 'rotated';
      checkKey(b.new_key);
      if (has(this.registry, b.new_key)) fail('E_KEY_DUPLICATE');
      this.registry[b.new_key] = binding(t.member_id, t.device_id, t.roles, b.effective_at);
      this.successor[b.key] = b.new_key;
    }
  }
  intentOp(p, b, member, idx) {
    const { hand, op, target: tg } = b;
    if (hand === 'grove:vault') {
      if (op !== 'erase') fail('E_SCHEMA', 'vault op');
      closed(tg, ['digests'], ['digests']);
      if (!Array.isArray(tg.digests) || !tg.digests.length) fail('E_SCHEMA');
      for (const dg of tg.digests) {
        const e = isStr(dg) && has(this.erasable, dg) ? this.erasable[dg] : null;
        if (!e || e.status !== 'live') fail('E_ERASE_TARGET');
      }
    } else if (hand === 'grove:config') {
      if (op === 'rotate_epoch') {
        if (has(tg, 'match_key')) fail('E_KEY_MATERIAL_IN_LOG');
        closed(tg, ['epoch', 'pack', 'commit'], ['epoch', 'pack', 'commit']);
        if (!isId(tg.epoch) || has(this.epochs, tg.epoch) || b64d(tg.commit, 'E_SCHEMA').length !== 32) fail('E_SCHEMA', 'epoch');
      } else if (op === 'enroll_keeper') {
        const ks = ['member_id', 'device_id', 'key', 'roles'];
        closed(tg, ks, ks);
        checkRoles(tg.roles);
        if (!tg.roles.includes('keeper') || !isId(tg.member_id) || !isId(tg.device_id)) fail('E_SCHEMA', 'enroll_keeper');
        checkKey(tg.key);
        if (has(this.registry, tg.key)) fail('E_KEY_DUPLICATE');
      } else if (op === 'clear_quarantine') {
        closed(tg, ['key'], ['key']);
        parseKey(tg.key);
        const q = has(this.quarantine, tg.key) ? this.quarantine[tg.key] : null;
        if (!q || q.cleared_at !== null) fail('E_REF', 'no open quarantine for key');
      } else fail('E_SCHEMA', 'config op');
    } else if (hand.startsWith('grove:')) fail('E_SCHEMA', 'hand');
    else if (this.cfg.ring >= 1 && this.membersWith('approver', idx).size < 2) fail('E_SOD_APPROVER_POOL');
    this.intents[p.id] = { hand, op, target: tg, proposer: member, approved_by: [], status: 'open', executed_at: null };
  }
  approvalOp(p, b, member, idx, entry, annot) {
    const it = this.intents[b.intent];
    if (it.status !== 'open') fail('E_INTENT_CLOSED');
    if (member === it.proposer) fail('E_SOD_SELF_APPROVE');
    if (it.approved_by.includes(member)) fail('E_SOD_DUPLICATE_MEMBER');
    if (b.outcome !== 'approve') return;
    it.approved_by = [...it.approved_by, member].sort();
    const need = it.hand.startsWith('grove:') ? this.cfg.keeper_quorum : 1;
    if (it.approved_by.length < need) return;
    it.status = 'approved'; it.executed_at = idx;
    const tgt = it.target;
    if (it.hand === 'grove:vault') {
      for (const dg of tgt.digests) {
        const e = has(this.erasable, dg) ? this.erasable[dg] : null;
        if (!e || e.status !== 'live') fail('E_ERASE_TARGET');
        e.status = 'erased'; e.tag = null; e.erased_at = idx;
        if (this.vault !== null) {
          if (this.aead()) delete this.vault.data_keys[dg]; // crypto-shred: key gone, record stays
          else delete this.vault.data[dg];
        }
      }
    } else if (it.op === 'enroll_keeper') {
      this.newBinding(tgt.member_id, tgt.device_id, tgt.key, tgt.roles, idx + 1);
    } else if (it.op === 'clear_quarantine') {
      const q = has(this.quarantine, tgt.key) ? this.quarantine[tgt.key] : null;
      if (!q || q.cleared_at !== null) fail('E_REF', 'no open quarantine for key');
      for (const k of q.keys) {
        const t = this.registry[k];
        if (t.until === null || t.until > idx + 1) t.until = Math.max(idx + 1, t.from);
        t.reason = 'forked';
      }
      q.cleared_at = idx; q.cleared_by = p.body.intent;
      if (!this.keeperQuorumOk()) fail('E_KEEPER_QUORUM');
    } else if (it.op === 'rotate_epoch') {
      const nw = tgt.epoch, old = this.epoch;
      const live = Object.keys(this.erasable).filter((d) => this.erasable[d].status === 'live').sort();
      let retag;
      if (this.mode === 'intake') {
        this.vaultCheck(nw, tgt.commit);
        const nk = b64d(this.vault.match_keys[nw]);
        retag = live.map((dg) => {
          const [, value] = openDisclosure(this.vaultDisclosure(dg));
          return { digest: dg, path: this.erasable[dg].path, tag: matchTag(nk, this.erasable[dg].path, value) };
        });
        delete this.vault.match_keys[old];
      } else {
        retag = ((entry.intake || {}).retag) || [];
        const got = retag.map((x) => x.digest).sort();
        if (got.length !== live.length || got.some((x, i) => x !== live[i])) fail('E_INTAKE_RECORD');
      }
      if (retag.length) annot.retag = retag;
      for (const x of retag) { this.erasable[x.digest].tag = x.tag; this.erasable[x.digest].epoch = nw; }
      this.epochs[old].until = idx + 1;
      this.epochs[nw] = { commit: tgt.commit, from: idx + 1, until: null };
      this.epoch = nw;
    }
  }
  erasableField(p, b, discs, idx, entry, annot) {
    if (has(b, 'value')) fail('E_ERASABLE_INLINE');
    const path = '/body/value';
    const sd = Array.isArray(b._sd) ? b._sd : [];
    let dg, tag, tags;
    if (this.mode === 'intake') {
      const hit = [...discs.entries()].filter(([d, v]) => v[0] === 'value' && sd.includes(d));
      if (hit.length !== 1) fail('E_DISCLOSURE', 'erasable value disclosure missing');
      const [d, [, value, disc]] = hit[0];
      dg = d;
      tag = matchTag(b64d(this.vault.match_keys[this.epoch]), path, value);
      if (this.aead()) {
        if (has(this.vault.records, dg)) fail('E_DISCLOSURE', 'digest reused');
        const dk = drbgTake(this.vault, 32), nonce = drbgTake(this.vault, 12);
        const rec = vaultSealRecord(dk, nonce, this.grove, this.epoch, p.id, path, disc);
        vaultCheckUnique(this.vault.records, this.vault.data_keys, rec, dk);
        this.vault.records[dg] = rec;
        this.vault.data_keys[dg] = b64e(dk);
      } else this.vault.data[dg] = disc;
      tags = [{ digest: dg, path, tag }];
    } else {
      tags = ((entry.intake || {}).tags) || [];
      if (tags.length !== 1 || !sd.includes(tags[0].digest) || tags[0].path !== path) fail('E_INTAKE_RECORD');
      dg = tags[0].digest; tag = tags[0].tag;
    }
    if (has(this.erasable, dg)) fail('E_DISCLOSURE', 'digest reused');
    annot.tags = tags;
    this.erasable[dg] = { packet: p.id, path, epoch: this.epoch, tag, status: 'live', erased_at: null };
  }
}

export function verifyForkProof(proof) {
  closed(proof, ['key', 'seq', 'packets'], ['key', 'seq', 'packets']);
  const pk = proof.packets;
  if (!Array.isArray(pk) || pk.length !== 2) fail('E_SCHEMA', 'fork proof needs 2 packets');
  const ids = [];
  let x;
  for (const x0 of pk) {
    x = validateValue(x0);
    checkSchema(x);
    verifyPacketCrypto(x);
    if (x.issuer.key !== proof.key || x.chain.seq !== proof.seq) fail('E_REF', 'packet does not match the claimed key and seq');
    ids.push(x.id);
  }
  if (ids[0] === ids[1]) fail('E_REF', 'same id is a resend, not a fork');
  if (!jcs(x.audience).equals(jcs(validateValue(pk[0]).audience))) fail('E_AUDIENCE', 'fork packets address different groves');
  return ids.sort();
}

// ---------------------------------------------------------------- AES-256-GCM (node:crypto), RFC 5116 AEAD
export function gcmEncrypt(key, iv, aad, pt) {
  if (key.length !== 32) fail('E_VAULT_KEY');
  const c = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(pt), c.final()]);
  return [ct, c.getAuthTag()];
}
export function gcmDecrypt(key, iv, aad, ct, tag) {
  if (key.length !== 32) fail('E_VAULT_KEY');
  if (tag.length !== 16) fail('E_VAULT_TAG');
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  d.setAAD(aad);
  d.setAuthTag(tag);
  const out = d.update(ct);
  try { return Buffer.concat([out, d.final()]); } catch { fail('E_VAULT_AUTH'); }
}
export function aeadSeal(key, nonce, aad, pt) {
  if (key.length !== 32) fail('E_VAULT_KEY');
  if (nonce.length !== 12) fail('E_VAULT_NONCE');
  const [ct, tag] = gcmEncrypt(key, nonce, aad, pt);
  return Buffer.concat([ct, tag]);
}
export function aeadOpen(key, nonce, aad, sealed) {
  if (key.length !== 32) fail('E_VAULT_KEY');
  if (nonce.length !== 12) fail('E_VAULT_NONCE');
  if (sealed.length < 16) fail('E_VAULT_TAG');
  return gcmDecrypt(key, nonce, aad, sealed.subarray(0, sealed.length - 16), sealed.subarray(sealed.length - 16));
}

// ---------------------------------------------------------------- Vault records (gp-vault-v1)
const VAULT_FIELDS = ['v', 'alg', 'digest', 'grove', 'epoch', 'packet', 'pointer', 'nonce', 'ct', 'tag'];
export const vaultAad = (grove, epoch, packet, pointer, digest) =>
  Buffer.concat([PREFIX_VAULT, jcs({ digest, epoch, grove, packet, pointer })]);
export function vaultSealRecord(key, nonce, grove, epoch, packet, pointer, disclosure) {
  const dg = disclosureDigest(disclosure);
  checkPointer(pointer);
  const sealed = aeadSeal(key, nonce, vaultAad(grove, epoch, packet, pointer, dg), Buffer.from(disclosure, 'ascii'));
  return { v: 'gp-vault-v1', alg: 'AEAD_AES_256_GCM', digest: dg, grove, epoch, packet, pointer, nonce: b64e(nonce),
    ct: b64e(sealed.subarray(0, sealed.length - 16)), tag: b64e(sealed.subarray(sealed.length - 16)) };
}
export function vaultOpenRecord(rec, key) {
  if (key === null || key === undefined) fail('E_VAULT_SHREDDED');
  closed(rec, VAULT_FIELDS, VAULT_FIELDS, 'E_VAULT_RECORD');
  if (rec.v !== 'gp-vault-v1' || rec.alg !== 'AEAD_AES_256_GCM') fail('E_VAULT_RECORD');
  for (const f of ['digest', 'grove', 'epoch', 'packet', 'pointer']) if (!isStr(rec[f])) fail('E_VAULT_RECORD');
  const k = isStr(key) ? b64d(key, 'E_VAULT_KEY') : Buffer.from(key);
  if (k.length !== 32) fail('E_VAULT_KEY');
  const nonce = b64d(rec.nonce, 'E_VAULT_RECORD');
  if (nonce.length !== 12) fail('E_VAULT_NONCE');
  const tag = b64d(rec.tag, 'E_VAULT_RECORD');
  if (tag.length !== 16) fail('E_VAULT_TAG');
  const ct = b64d(rec.ct, 'E_VAULT_RECORD');
  const pt = gcmDecrypt(k, nonce, vaultAad(rec.grove, rec.epoch, rec.packet, rec.pointer, rec.digest), ct, tag);
  let disc;
  try {
    if (pt.some((x) => x > 0x7f)) throw new GPError('E_VAULT_DIGEST');
    disc = pt.toString('ascii');
    openDisclosure(disc);
  } catch (e) { if (e instanceof GPError) fail('E_VAULT_DIGEST'); throw e; }
  if (disclosureDigest(disc) !== rec.digest) fail('E_VAULT_DIGEST');
  return disc;
}
export function vaultCheckUnique(records, dataKeys, newRec, newKey) {
  if (Object.values(records).some((r) => r.nonce === newRec.nonce)) fail('E_VAULT_NONCE_REUSE');
  if (Object.values(dataKeys).includes(b64e(newKey))) fail('E_VAULT_KEY_REUSE');
}

// ---------------------------------------------------------------- exact decimals (scaled BigInt, 18 digits)
const DEC = /^-?[0-9]+(\.[0-9]{1,18})?$/;
const DEC_SCALE = 10n ** 18n;
export function decParse(v) {
  if (typeof v === 'number' && Number.isInteger(v)) return BigInt(v) * DEC_SCALE;
  if (!isStr(v) || !DEC.test(v)) return null;
  const neg = v.startsWith('-');
  const body = neg ? v.slice(1) : v;
  const [ip, fp = ''] = body.split('.');
  const n = BigInt(ip) * DEC_SCALE + BigInt((fp + '0'.repeat(18)).slice(0, 18));
  return neg ? -n : n;
}
export function decStr(n) {
  const neg = n < 0n;
  if (neg) n = -n;
  const ip = n / DEC_SCALE, fp = n % DEC_SCALE;
  let s = ip.toString();
  const fs = fp.toString().padStart(18, '0').replace(/0+$/, '');
  if (fs) s += '.' + fs;
  return neg && n !== 0n ? '-' + s : s;
}
const babs = (x) => (x < 0n ? -x : x);

// ---------------------------------------------------------------- gp-pred-v1 detector catalog
const jkeyCmp = (a, b) => Buffer.compare(jcs(a), jcs(b));
const jeq = (a, b) => jcs(a).equals(jcs(b));
const DETECTORS = {
  value_mismatch: [['entity', 'field', 'sources'], ['where']],
  ledger_gap: [['entity', 'field'], ['partition', 'where']],
  status_conflict: [['entity', 'field', 'source_a', 'source_b', 'conflicts'], []],
  duplicate_serial: [['entity', 'field'], ['where']],
  data_quality: [['entity', 'field', 'rule'], ['arg']],
  missing_record: [['entity', 'field'], ['where']],
  aggregate_variance: [['entity', 'field', 'source_a', 'tolerance'], ['group_by', 'source_b', 'expected']],
  temporal_order: [['entity', 'before', 'after'], []],
  claim_check: [['claim', 'expect'], []],
  field_authority_drift: [['entity', 'field'], ['where']],
};
const ERASABLE_OK = ['value_mismatch', 'duplicate_serial', 'missing_record', 'status_conflict', 'field_authority_drift'];
const DQ_TYPES = ['array', 'boolean', 'decimal', 'integer', 'null', 'object', 'string'];
const DQ_FORMATS = ['ascii-printable', 'base64url', 'gp-time-v1', 'nfc'];
const PE = (d) => fail('E_PRED', d);
function pstr(v) { if (!isStr(v) || v.length === 0 || cpLen(v) > 64) PE('string parameter'); return v; }
function pdec(v) { if (!isStr(v) || decParse(v) === null) PE('decimal parameter must be a decimal string'); return decParse(v); }
function pint(v) { if (!isInt(v)) PE('integer parameter'); return v; }

export function checkPredicate(pred, pack) {
  if (!isObj(pred)) PE('predicate must be an object (Draft 0.1 expr strings are gone)');
  for (const k of Object.keys(pred)) if (!['lang', 'detector', 'params', 'max_findings'].includes(k)) PE('unknown predicate member ' + k);
  if (pred.lang !== 'gp-pred-v1') PE('lang');
  const det = pred.detector;
  if (!isStr(det) || !has(DETECTORS, det)) PE('unknown detector');
  const mf = has(pred, 'max_findings') ? pred.max_findings : 0;
  if (!isInt(mf) || mf < 0) PE('max_findings');
  const pa = pred.params;
  if (!isObj(pa)) PE('params');
  const [req, opt] = DETECTORS[det];
  for (const k of Object.keys(pa)) if (!req.includes(k) && !opt.includes(k)) PE('undeclared parameter ' + k);
  for (const k of req) if (!has(pa, k)) PE('missing parameter ' + k);
  if (det === 'claim_check') {
    if (!isStr(pa.claim) || !/^gp1:sha256:[0-9a-f]{64}$/.test(pa.claim)) PE('claim id');
    if (!['holding', 'untested', 'falsified'].includes(pa.expect)) PE('expect');
    return pred;
  }
  const ent = pstr(pa.entity);
  if (!has(pack.entities, ent)) PE('entity not declared by the pack');
  const erasable = new Set(pack.erasable || []);
  const fields = ['field', 'partition', 'group_by', 'before', 'after'].filter((k) => has(pa, k)).map((k) => pstr(pa[k]));
  const where = has(pa, 'where') ? pa.where : {};
  if (!isObj(where)) PE('where must be an object of exact-equality tests');
  for (const k of Object.keys(where)) {
    pstr(k);
    if (erasable.has(ent + '.' + k)) PE('where cannot test an erasable field');
  }
  for (const f of fields) {
    if (erasable.has(ent + '.' + f) && (!ERASABLE_OK.includes(det) || f !== pa.field)) PE('detector not allowed on an erasable field');
  }
  if (det === 'value_mismatch') {
    const s = pa.sources;
    if (!Array.isArray(s) || s.length !== 2 || s[0] === s[1]) PE('sources must be 2 distinct sources');
    s.forEach(pstr);
  } else if (det === 'status_conflict') {
    pstr(pa.source_a); pstr(pa.source_b);
    const c = pa.conflicts;
    if (!Array.isArray(c) || !c.length || c.some((x) => !Array.isArray(x) || x.length !== 2)) PE('conflicts must be [[a, b], ...]');
  } else if (det === 'data_quality') {
    const rule = pa.rule, hasArg = has(pa, 'arg');
    if (rule === 'required') { if (hasArg) PE('required takes no arg'); } else if (!hasArg) PE('missing arg');
    else {
      const a = pa.arg;
      if (rule === 'type') { if (!DQ_TYPES.includes(a)) PE('type'); } else if (rule === 'enum') { if (!Array.isArray(a) || !a.length) PE('enum'); } else if (rule === 'format') { if (!DQ_FORMATS.includes(a)) PE('format'); } else if (['length_range', 'int_range', 'decimal_range'].includes(rule)) {
        if (!isObj(a) || Object.keys(a).sort().join(',') !== 'max,min') PE('range needs exactly min and max');
        const conv = rule === 'decimal_range' ? pdec : (v) => BigInt(pint(v));
        const lo = conv(a.min), hi = conv(a.max);
        if (lo > hi || (rule === 'length_range' && lo < 0n)) PE('range');
      } else PE('unknown rule');
    }
  } else if (det === 'aggregate_variance') {
    pstr(pa.source_a);
    if (has(pa, 'source_b') === has(pa, 'expected')) PE('exactly one of source_b or expected');
    if (has(pa, 'source_b')) pstr(pa.source_b); else pdec(pa.expected);
    if (pdec(pa.tolerance) < 0n) PE('tolerance');
  }
  return pred;
}

export function checkTables(tables) {
  closed(tables, ['pack', 'observations', 'claims'], ['pack', 'observations']);
  const pack = tables.pack;
  closed(pack, ['entities', 'authority', 'erasable'], ['entities']);
  if (!isObj(pack.entities) || !Object.keys(pack.entities).length) fail('E_SCHEMA', 'entities');
  for (const d of Object.values(pack.entities)) {
    closed(d, ['closed_world', 'keys'], ['closed_world']);
    if (typeof d.closed_world !== 'boolean') fail('E_SCHEMA', 'closed_world');
    const ks = has(d, 'keys') ? d.keys : [];
    if (!Array.isArray(ks) || ks.some((k) => !isStr(k))) fail('E_SCHEMA', 'keys');
  }
  const auth = has(pack, 'authority') ? pack.authority : {};
  if (!isObj(auth)) fail('E_SCHEMA', 'authority');
  for (const rank of Object.values(auth)) {
    if (!Array.isArray(rank) || !rank.length || rank.some((x) => !isStr(x)) || new Set(rank).size !== rank.length) fail('E_SCHEMA', 'authority ranking');
  }
  const er = has(pack, 'erasable') ? pack.erasable : [];
  if (!Array.isArray(er) || er.some((x) => !isStr(x))) fail('E_SCHEMA', 'erasable');
  if (!Array.isArray(tables.observations)) fail('E_SCHEMA', 'observations');
  for (const o of tables.observations) {
    closed(o, ['entity', 'key', 'field', 'source', 'log_index', 'value', 'tag'], ['entity', 'key', 'field', 'source', 'log_index']);
    for (const k of ['entity', 'key', 'field', 'source']) if (!isStr(o[k])) fail('E_SCHEMA', 'observation');
    if (!has(pack.entities, o.entity) || !isInt(o.log_index) || o.log_index < 0) fail('E_SCHEMA', 'observation');
    const isEr = er.includes(o.entity + '.' + o.field);
    if (has(o, 'tag') === has(o, 'value') || has(o, 'tag') !== isEr) fail('E_SCHEMA', 'erasable fields carry only tags; others only values');
    if (has(o, 'tag') && (!isStr(o.tag) || b64d(o.tag, 'E_SCHEMA').length !== 32)) fail('E_SCHEMA', 'tag');
  }
  const cl = has(tables, 'claims') ? tables.claims : {};
  if (!isObj(cl) || Object.values(cl).some((v) => !['holding', 'untested', 'falsified'].includes(v))) fail('E_SCHEMA', 'claims');
  return tables;
}

class PredTables {
  constructor(t) {
    this.pack = t.pack;
    this.claims = has(t, 'claims') ? t.claims : {};
    this.latest = new Map(); // JSON [entity,key,field,source] -> [log_index, value]
    this.keys = new Map();
    for (const o of t.observations) {
      const v = has(o, 'tag') ? { tag: o.tag } : o.value;
      const k = JSON.stringify([o.entity, o.key, o.field, o.source]);
      if (!this.latest.has(k) || this.latest.get(k)[0] < o.log_index) this.latest.set(k, [o.log_index, v, o.entity, o.key, o.field, o.source]);
      if (!this.keys.has(o.entity)) this.keys.set(o.entity, new Set());
      this.keys.get(o.entity).add(o.key);
    }
    for (const [e, d] of Object.entries(this.pack.entities)) {
      if (!this.keys.has(e)) this.keys.set(e, new Set());
      for (const k of d.keys || []) this.keys.get(e).add(k);
    }
  }
  universe(ent) { return [...(this.keys.get(ent) || [])].sort(jkeyCmp); }
  closedWorld(ent) { return this.pack.entities[ent].closed_world === true; }
  sourceValue(ent, key, field, source) {
    const x = this.latest.get(JSON.stringify([ent, key, field, source]));
    return x === undefined ? undefined : x[1];
  }
  ranking(ent, field) {
    const a = has(this.pack, 'authority') ? this.pack.authority : {};
    return has(a, ent + '.' + field) ? a[ent + '.' + field] : null;
  }
  current(ent, key, field) {
    const rank = this.ranking(ent, field);
    if (rank !== null) {
      for (const s of rank) {
        const x = this.latest.get(JSON.stringify([ent, key, field, s]));
        if (x !== undefined) return [x[1], s];
      }
      return null;
    }
    let best = null;
    for (const x of this.latest.values()) {
      if (x[2] === ent && x[3] === key && x[4] === field && (best === null || x[0] > best[0])) best = x;
    }
    return best === null ? null : [best[1], best[5]];
  }
  matches(ent, key, where) {
    for (const f of Object.keys(where)) {
      const c = this.current(ent, key, f);
      if (c === null || !jeq(c[0], where[f])) return false;
    }
    return true;
  }
}

const isTime = (v) => { try { checkTime(v); return true; } catch { return false; } };
function dqOk(rule, arg, v) {
  if (rule === 'required') return true;
  if (rule === 'type') {
    return {
      string: isStr(v), integer: isInt(v), decimal: isStr(v) && decParse(v) !== null, boolean: typeof v === 'boolean',
      null: v === null, object: isObj(v), array: Array.isArray(v),
    }[arg];
  }
  if (rule === 'enum') return arg.some((x) => jeq(x, v));
  if (rule === 'length_range') return isStr(v) && arg.min <= cpLen(v) && cpLen(v) <= arg.max;
  if (rule === 'int_range') return isInt(v) && arg.min <= v && v <= arg.max;
  if (rule === 'decimal_range') {
    const d = typeof v === 'boolean' ? null : decParse(v);
    return d !== null && decParse(arg.min) <= d && d <= decParse(arg.max);
  }
  if (rule === 'format') {
    if (!isStr(v)) return false;
    if (arg === 'gp-time-v1') return isTime(v);
    if (arg === 'base64url') { try { b64d(v); return true; } catch { return false; } }
    if (arg === 'nfc') return v.normalize('NFC') === v;
    return [...v].every((ch) => { const o = ch.codePointAt(0); return o >= 0x20 && o <= 0x7e; });
  }
  return false;
}

export function evalPredicate(pred, tables) {
  const t = new PredTables(checkTables(validateValue(tables)));
  checkPredicate(pred, t.pack);
  const det = pred.detector, pa = pred.params;
  const mf = has(pred, 'max_findings') ? pred.max_findings : 0;
  let findings = [];
  let count = null;
  let world = 'closed';
  if (det === 'claim_check') {
    if (!has(t.claims, pa.claim)) PE('claim_check names an unknown contract');
    const st = t.claims[pa.claim];
    if (st !== pa.expect) findings.push({ claim: pa.claim, status: st });
  } else {
    const ent = pa.entity;
    world = t.closedWorld(ent) ? 'closed' : 'open';
    const where = has(pa, 'where') ? pa.where : {};
    const keys = t.universe(ent).filter((k) => t.matches(ent, k, where));
    const f = pa.field;
    if (det === 'value_mismatch') {
      for (const k of keys) {
        const a = t.sourceValue(ent, k, f, pa.sources[0]), b = t.sourceValue(ent, k, f, pa.sources[1]);
        if (a !== undefined && b !== undefined && !jeq(a, b)) findings.push({ key: k, a, b });
      }
    } else if (det === 'status_conflict') {
      const bad = new Set(pa.conflicts.map((x) => jcs(x).toString('hex')));
      for (const k of keys) {
        const a = t.sourceValue(ent, k, f, pa.source_a), b = t.sourceValue(ent, k, f, pa.source_b);
        if (a !== undefined && b !== undefined && bad.has(jcs([a, b]).toString('hex'))) findings.push({ key: k, a, b });
      }
    } else if (det === 'duplicate_serial') {
      const groups = new Map();
      for (const k of keys) {
        const c = t.current(ent, k, f);
        if (c === null) continue;
        const h = jcs(c[0]).toString('hex');
        if (!groups.has(h)) groups.set(h, [c[0], []]);
        groups.get(h)[1].push(k);
      }
      for (const [v, ks] of groups.values()) if (ks.length > 1) findings.push({ value: v, keys: ks.sort(jkeyCmp) });
    } else if (det === 'missing_record') {
      if (world !== 'closed') PE('missing_record needs a closed-world entity set');
      for (const k of keys) if (t.current(ent, k, f) === null) findings.push({ key: k });
    } else if (det === 'field_authority_drift') {
      const rank = t.ranking(ent, f);
      if (rank === null) PE('field_authority_drift needs a ranked field');
      for (const k of keys) {
        const c = t.current(ent, k, f);
        if (c === null) continue;
        const dissent = rank.filter((s) => { const v = t.sourceValue(ent, k, f, s); return v !== undefined && !jeq(v, c[0]); }).sort();
        if (c[1] !== rank[0] || dissent.length) findings.push({ key: k, source: c[1], dissent });
      }
    } else if (det === 'ledger_gap') {
      const parts = new Map();
      for (const k of keys) {
        const c = t.current(ent, k, f);
        if (c === null || !isInt(c[0])) continue;
        let pv = null;
        if (has(pa, 'partition')) {
          const pc = t.current(ent, k, pa.partition);
          if (pc === null) continue;
          pv = pc[0];
        }
        const h = jcs(pv).toString('hex');
        if (!parts.has(h)) parts.set(h, [pv, new Set()]);
        parts.get(h)[1].add(c[0]);
      }
      let n = 0n;
      for (const [pv, vals] of parts.values()) {
        const s = [...vals].map(BigInt).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
        for (let i = 0; i + 1 < s.length; i++) {
          if (s[i + 1] - s[i] > 1n) {
            findings.push({ partition: pv, from: Number(s[i] + 1n), to: Number(s[i + 1] - 1n) });
            n += s[i + 1] - s[i] - 1n;
          }
        }
      }
      count = Number(n);
    } else if (det === 'data_quality') {
      const rule = pa.rule, arg = pa.arg;
      for (const k of keys) {
        const c = t.current(ent, k, f);
        if (c === null) { if (rule === 'required') findings.push({ key: k, value: null }); continue; }
        if (!dqOk(rule, arg, c[0])) findings.push({ key: k, value: c[0] });
      }
    } else if (det === 'aggregate_variance') {
      const tol = decParse(pa.tolerance);
      const groups = new Map();
      for (const k of keys) {
        let gv = null;
        if (has(pa, 'group_by')) {
          const gc = t.current(ent, k, pa.group_by);
          if (gc === null) continue;
          gv = gc[0];
        }
        const h = jcs(gv).toString('hex');
        if (!groups.has(h)) groups.set(h, [gv, 0n, 0n]);
        const g = groups.get(h);
        const a = decParse(t.sourceValue(ent, k, f, pa.source_a));
        g[1] += a === null ? 0n : a;
        if (has(pa, 'source_b')) {
          const b = decParse(t.sourceValue(ent, k, f, pa.source_b));
          g[2] += b === null ? 0n : b;
        }
      }
      for (const [gv, sa, sb0] of groups.values()) {
        const sb = has(pa, 'expected') ? decParse(pa.expected) : sb0;
        if (babs(sa - sb) > tol) findings.push({ group: gv, a: decStr(sa), b: decStr(sb), diff: decStr(babs(sa - sb)) });
      }
    } else if (det === 'temporal_order') {
      for (const k of keys) {
        const b = t.current(ent, k, pa.before), a = t.current(ent, k, pa.after);
        if (b === null || a === null || !isTime(b[0]) || !isTime(a[0])) continue;
        if (a[0] < b[0]) findings.push({ key: k, before: b[0], after: a[0] });
      }
    }
  }
  findings = findings.sort(jkeyCmp);
  if (count === null) count = findings.length;
  const assurance = count > 0 ? 'detected' : (world === 'closed' ? 'absent' : 'not_detected');
  return { count, findings, passed: count <= mf, assurance };
}

export function claimStatus(contractPred, tables, receipts) {
  const ev = evalPredicate(contractPred, tables);
  const maxF = has(contractPred, 'max_findings') ? contractPred.max_findings : 0;
  let status = 'untested', flagged = false, everFalse = false;
  if (!Array.isArray(receipts)) fail('E_SCHEMA', 'receipts');
  for (const r of receipts) {
    closed(r, ['verdict', 'probe'], ['verdict']);
    if (!['falsified_in_validation', 'survived_validation', 'inconclusive'].includes(r.verdict)) fail('E_SCHEMA', 'verdict');
    const pr = has(r, 'probe') ? r.probe : null;
    if (pr !== null) {
      closed(pr, ['world', 'findings'], ['world', 'findings']);
      if (!['closed', 'open'].includes(pr.world) || !isInt(pr.findings) || pr.findings < 0) fail('E_SCHEMA', 'probe');
    }
    if (r.verdict === 'falsified_in_validation') { status = 'falsified'; flagged = false; everFalse = true; } else if (r.verdict === 'survived_validation') {
      if (pr === null) {
        if (everFalse) { flagged = true; continue; }
        status = 'holding'; flagged = false;
      } else if (pr.world === 'open' && pr.findings === 0) flagged = true;
      else if (pr.findings > maxF) flagged = true;
      else { status = 'holding'; flagged = false; }
    } else flagged = true;
  }
  const contradiction = !ev.passed;
  if (contradiction) status = 'falsified';
  return { status, flagged, field_contradiction: contradiction, assurance: ev.assurance };
}

// ---------------------------------------------------------------- RFC 9162 Merkle tree and Ring 2 checkpoints
export const leafHash = (d) => sha256(Buffer.concat([Buffer.from([0]), d]));
export const nodeHash = (l, r) => sha256(Buffer.concat([Buffer.from([1]), l, r]));
export function splitK(n) { let k = 1; while (k * 2 < n) k *= 2; return k; }
export function mth(leaves) {
  const n = leaves.length;
  if (n === 0) return sha256(Buffer.alloc(0));
  if (n === 1) return leafHash(leaves[0]);
  const k = splitK(n);
  return nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}
export function inclusionPath(m, leaves) {
  const n = leaves.length;
  if (!(m >= 0 && m < n)) fail('E_MERKLE_INDEX');
  if (n === 1) return [];
  const k = splitK(n);
  if (m < k) return [...inclusionPath(m, leaves.slice(0, k)), mth(leaves.slice(k))];
  return [...inclusionPath(m - k, leaves.slice(k)), mth(leaves.slice(0, k))];
}
function subproof(m, leaves, b) {
  const n = leaves.length;
  if (m === n) return b ? [] : [mth(leaves)];
  const k = splitK(n);
  if (m <= k) return [...subproof(m, leaves.slice(0, k), b), mth(leaves.slice(k))];
  return [...subproof(m - k, leaves.slice(k), false), mth(leaves.slice(0, k))];
}
export function consistencyPath(m, leaves) {
  const n = leaves.length;
  if (!(m >= 0 && m <= n)) fail('E_MERKLE_INDEX');
  if (m === 0 || m === n) return [];
  return subproof(m, leaves, true);
}
const HEX64 = /^[0-9a-f]{64}$/;
function hashes(hexes) {
  if (!Array.isArray(hexes)) fail('E_MERKLE_ENCODING');
  return hexes.map((h) => { if (!isStr(h) || !HEX64.test(h)) fail('E_MERKLE_ENCODING'); return Buffer.from(h, 'hex'); });
}
// Merkle index arithmetic stays below 2^53, so the bit operations use Math (no 32-bit truncation).
const odd = (x) => x % 2 === 1;
const half = (x) => Math.floor(x / 2);
const isPow2 = (x) => { while (x > 1 && x % 2 === 0) x /= 2; return x === 1; };
export function verifyInclusion(leafHex, index, size, proof, root) {
  if (!isStr(leafHex) || !/^(?:[0-9a-f]{2})*$/.test(leafHex)) fail('E_MERKLE_ENCODING');
  const path = hashes(proof), rt = hashes([root])[0];
  if (!isInt(index) || !isInt(size) || index < 0 || index >= size) fail('E_MERKLE_INDEX');
  let fn = index, sn = size - 1, r = leafHash(Buffer.from(leafHex, 'hex'));
  for (const p of path) {
    if (sn === 0) fail('E_MERKLE_PROOF', 'proof too long');
    if (odd(fn) || fn === sn) {
      r = nodeHash(p, r);
      if (!odd(fn)) while (!odd(fn) && fn !== 0) { fn = half(fn); sn = half(sn); }
    } else r = nodeHash(r, p);
    fn = half(fn); sn = half(sn);
  }
  if (sn !== 0 || !r.equals(rt)) fail('E_MERKLE_PROOF');
}
export function verifyConsistency(m, n, rootM, rootN, proof) {
  let path = hashes(proof);
  const [rm, rn] = hashes([rootM, rootN]);
  if (!isInt(m) || !isInt(n) || m < 0 || m > n) fail('E_MERKLE_INDEX');
  if (m === n) { if (path.length || !rm.equals(rn)) fail('E_MERKLE_PROOF'); return; }
  if (m === 0) { if (path.length || !rm.equals(sha256(Buffer.alloc(0)))) fail('E_MERKLE_PROOF'); return; }
  if (!path.length) fail('E_MERKLE_PROOF');
  if (isPow2(m)) path = [rm, ...path];
  let fn = m - 1, sn = n - 1;
  while (odd(fn)) { fn = half(fn); sn = half(sn); }
  let fr = path[0], sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0) fail('E_MERKLE_PROOF', 'proof too long');
    if (odd(fn) || fn === sn) {
      fr = nodeHash(c, fr); sr = nodeHash(c, sr);
      if (!odd(fn)) while (!odd(fn) && fn !== 0) { fn = half(fn); sn = half(sn); }
    } else sr = nodeHash(sr, c);
    fn = half(fn); sn = half(sn);
  }
  if (sn !== 0 || !fr.equals(rm) || !sr.equals(rn)) fail('E_MERKLE_PROOF');
}

const CP_FIELDS = ['v', 'grove', 'ring', 'log_size', 'head', 'root', 'state_hash', 'time'];
export const checkpointMsg = (cp) => Buffer.concat([PREFIX_CHECKPOINT, sha256(jcs(cp))]);
export function signCheckpoint(cp, seeds) {
  const m = checkpointMsg(cp);
  return { checkpoint: cp, sigs: seeds.map((s) => ({ key: keyStr(edPublic(s)), value: b64e(edSign(s, m)) })) };
}
export function checkpointSigners(env0, grove) {
  const env = validateValue(env0);
  closed(env, ['checkpoint', 'sigs'], ['checkpoint', 'sigs']);
  const cp = env.checkpoint;
  closed(cp, CP_FIELDS, CP_FIELDS);
  if (cp.v !== 'gp-checkpoint-v1' || !isInt(cp.log_size) || cp.log_size < 0) fail('E_SCHEMA', 'checkpoint');
  for (const f of ['head', 'root', 'state_hash']) if (!isStr(cp[f]) || !HEX64.test(cp[f])) fail('E_SCHEMA', 'checkpoint hash');
  checkTime(cp.time);
  if (cp.grove !== grove.grove || cp.ring !== grove.cfg.ring) fail('E_AUDIENCE');
  if (cp.ring < 2) fail('E_AUDIENCE', 'Merkle checkpoints are Ring 2 and above');
  const m = checkpointMsg(cp);
  const seen = new Set(), members = new Set();
  if (!Array.isArray(env.sigs)) fail('E_SCHEMA');
  for (const s of env.sigs) {
    closed(s, ['key', 'value'], ['key', 'value']);
    const r = isStr(s.key) ? grove.active(s.key, cp.log_size) : null;
    if (seen.has(s.key) || r === null || !r.roles.includes('keeper') || grove.quarantined(s.key) !== null) fail('E_CHECKPOINT_SIG', 'signer is not an active keeper device');
    seen.add(s.key);
    try { edVerify(parseKey(s.key), m, b64d(s.value, 'E_SIG_ENCODING')); } catch (e) { if (e instanceof GPError) fail('E_CHECKPOINT_SIG'); throw e; }
    members.add(r.member_id);
  }
  if (members.size < grove.cfg.keeper_quorum) fail('E_CHECKPOINT_QUORUM');
  return cp;
}
export function verifyCheckpoint(env, grove) {
  const cp = checkpointSigners(env, grove);
  if (cp.log_size !== grove.log_size) fail('E_CHECKPOINT_MISMATCH', 'replay to log_size first');
  if (cp.head !== grove.head || cp.root !== grove.merkleRoot().toString('hex') || cp.state_hash !== grove.stateHash()) fail('E_CHECKPOINT_MISMATCH');
  return cp;
}
export function checkpointEquivocation(a0, b0, grove) {
  const a = checkpointSigners(a0, grove), b = checkpointSigners(b0, grove);
  return a.log_size === b.log_size && (a.root !== b.root || a.head !== b.head);
}
