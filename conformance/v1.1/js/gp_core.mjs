// SPDX-License-Identifier: Apache-2.0
// grove-packet.v1 (Draft 0.2) core for the v1.1 Conformance Delta Pack.
// Node 18+ built-ins only. Ed25519 signing/verification uses node:crypto;
// the strict acceptance policy (canonical key, small order, S < L) is
// enforced by BigInt pre-checks so results match the Python reference.
import crypto from 'node:crypto';

export const SAFE_INT = 9007199254740991;
const GP = 'grove-packet.v1';
const PREFIX_SIG = Buffer.from('grove-packet.v1/sig\n', 'ascii');
const PREFIX_GENESIS = Buffer.from('grove-packet.v1/genesis\n', 'ascii');
const PREFIX_LOG = Buffer.from('grove-packet.v1/log\n', 'ascii');
const PREFIX_EPOCH = Buffer.from('grove-packet.v1/epoch\n', 'ascii');
const MAX_PACKET = 65536;
const ROLES = ['approver', 'keeper', 'steward', 'verifier'];
const CORE_KINDS = ['approval', 'decision', 'evidence', 'intent', 'key', 'pin', 'receipt', 'revoke'];

export class GPError extends Error {
  constructor(code, detail = '') {
    super(code + (detail ? ': ' + detail : ''));
    this.code = code;
    this.detail = detail;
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
const isId = (s) => isStr(s) && s.length > 0 && s.length <= 64;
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
  if (!isInt(q) || q < 2 || q > new Set(keeperDevs.values()).size) fail('E_GENESIS_QUORUM', 'quorum must be >= 2 and <= distinct keeper members');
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
const STATE_FIELDS = ['head', 'log_size', 'epoch', 'epochs', 'registry', 'chains', 'by_key', 'ids', 'intents', 'contracts', 'erasable', 'tainted', 'vault'];
const binding = (member_id, device_id, roles, from) => ({ member_id, device_id, roles: [...roles], from, until: null, reason: null, compromised_from: null });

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
    this.by_key = {};
    this.ids = [];
    this.intents = {};
    this.contracts = {};
    this.erasable = {};
    this.tainted = [];
    this.vault = vault === null || vault === undefined ? null : clone(vault);
    if (mode === 'intake') this.vaultCheck(this.epoch, cfg.epoch.commit);
  }
  vaultCheck(epoch, commit) {
    const mk = (this.vault && this.vault.match_keys) || {};
    const k = has(mk, epoch) ? mk[epoch] : undefined;
    if (k === undefined || epochCommit(epoch, b64d(k)) !== commit) fail('E_EPOCH_KEY_MISMATCH');
  }
  active(key, idx) {
    const r = this.registry[key];
    if (!r || idx < r.from) return null;
    if (r.until !== null && idx >= r.until) return null;
    return r;
  }
  membersWith(role, idx) {
    const s = new Set();
    for (const k of Object.keys(this.registry)) { const r = this.active(k, idx); if (r && r.roles.includes(role)) s.add(r.member_id); }
    return s;
  }
  state() {
    return {
      v: 'gp-state-v1', grove: this.grove, log_size: this.log_size, head: this.head, epoch: this.epoch,
      epochs: this.epochs, registry: this.registry, intents: this.intents, erasable: this.erasable,
      tainted: [...this.tainted].sort(), entities: {}, discrepancies: [], claims: {},
    };
  }
  stateHash() { return sha256(jcs(this.state())).toString('hex'); }
  headBuf() { return Buffer.from(this.head, 'hex'); }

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
      const tgt = this.registry[b.key];
      if (b.op === 'retire' && tgt && tgt.member_id === signer.member_id) return null;
      if (b.op === 'rotate' && b.key === p.issuer.key) return null;
      return ['keeper'];
    }
    return null;
  }
  _submit(entry) {
    const idx = this.log_size;
    const p = validateValue(entry.packet);
    checkSchema(p);
    if (!this.cfg.kinds.includes(p.kind)) fail('E_KIND');
    verifyPacketCrypto(p);
    const key = p.issuer.key;
    const r = has(this.registry, key) ? this.registry[key] : null;
    if (!r || idx < r.from) fail('E_ROLE_UNENROLLED', 'key not enrolled');
    if (r.until !== null && idx >= r.until) fail('E_KEY_REVOKED');
    const need = this.requiredRole(p, r);
    if (need !== null && !need.some((x) => r.roles.includes(x))) fail('E_ROLE_UNENROLLED', 'role not enrolled for this kind');
    const aud = p.audience;
    if (aud.grove !== this.grove || aud.ring !== this.cfg.ring) fail('E_AUDIENCE');
    if (aud.epoch !== this.epoch) fail('E_EPOCH_MISMATCH');
    const last = has(this.chains, key) ? this.chains[key] : null;
    const [es, ep] = last === null ? [0, null] : [last[0] + 1, last[1]];
    if (p.chain.seq !== es || p.chain.prev !== ep) fail('E_CHAIN');
    if (this.ids.includes(p.id)) fail('E_CHAIN', 'duplicate');
    const discs = new Map();
    const sdAll = collectSd(p.body, new Set());
    for (const disc of entry.disclosures || []) {
      const [name, value] = openDisclosure(disc);
      const dg = disclosureDigest(disc);
      if (!sdAll.has(dg) || discs.has(dg)) fail('E_DISCLOSURE');
      discs.set(dg, [name, value, disc]);
    }
    const annot = {};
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
    const rec = { log_index: idx, packet: p.id, intake: annot };
    this.head = sha256(Buffer.concat([PREFIX_LOG, this.headBuf(), sha256(jcs(rec))])).toString('hex');
    this.log_size = idx + 1;
    this.chains[key] = [p.chain.seq, p.id];
    (this.by_key[key] = this.by_key[key] || []).push([idx, p.id]);
    this.ids.push(p.id);
    return rec;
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
    for (const r of Object.values(this.registry)) if (r.roles.includes('keeper') && r.until === null) live.add(r.member_id);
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
      if (b.effective_at < idx) fail('E_SCHEMA', 'effective_at in the past');
      t.until = b.effective_at; t.reason = 'rotated';
      checkKey(b.new_key);
      if (has(this.registry, b.new_key)) fail('E_KEY_DUPLICATE');
      this.registry[b.new_key] = binding(t.member_id, t.device_id, t.roles, b.effective_at);
    }
  }
  intentOp(p, b, member, idx) {
    const { hand, op, target: tg } = b;
    if (hand === 'grove:vault') {
      if (op !== 'erase') fail('E_SCHEMA', 'vault op');
      closed(tg, ['digests'], ['digests']);
      if (!Array.isArray(tg.digests) || !tg.digests.length) fail('E_SCHEMA');
      for (const dg of tg.digests) {
        const e = has(this.erasable, dg) ? this.erasable[dg] : null;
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
        if (this.vault !== null) delete this.vault.data[dg];
      }
    } else if (it.op === 'enroll_keeper') {
      this.newBinding(tgt.member_id, tgt.device_id, tgt.key, tgt.roles, idx + 1);
    } else if (it.op === 'rotate_epoch') {
      const nw = tgt.epoch, old = this.epoch;
      const live = Object.keys(this.erasable).filter((d) => this.erasable[d].status === 'live').sort();
      let retag;
      if (this.mode === 'intake') {
        this.vaultCheck(nw, tgt.commit);
        const nk = b64d(this.vault.match_keys[nw]);
        retag = live.map((dg) => {
          const [, value] = openDisclosure(this.vault.data[dg]);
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
      this.vault.data[dg] = disc;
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
