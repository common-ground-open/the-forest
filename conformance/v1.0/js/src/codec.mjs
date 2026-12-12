// SPDX-License-Identifier: Apache-2.0
// Strict I-JSON parsing, RFC 8785 JCS, strict base64url, NFC checks.
// Independent implementation; behaviour must match python/grove_packet/codec.py.
//
// Objects produced by the parser have a null prototype so that member names
// such as "__proto__", "constructor" or "toString" are ordinary data.

export class GPError extends Error {
  constructor(code, path = '', msg = '') {
    super(`${code} ${path} ${msg}`);
    this.code = code;
    this.path = path;
  }
}

export const MAX_SAFE = 2 ** 53 - 1;
const MAX_DEPTH = 64;
const NUM_RE = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;
const HEX4 = /^[0-9A-Fa-f]{4}$/;
const ESC = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };

export const has = (o, k) => o !== null && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k);
export const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
export const obj = () => Object.create(null);

class Parser {
  constructor(s) { this.s = s; this.i = 0; this.n = s.length; }
  fail(code = 'E_JSON_SYNTAX', msg = 'malformed JSON') { throw new GPError(code, '', `${msg} at ${this.i}`); }
  ws() {
    const s = this.s;
    while (this.i < this.n) {
      const c = s[this.i];
      if (c === ' ' || c === '\t' || c === '\n' || c === '\r') this.i++; else break;
    }
  }
  value(depth) {
    if (depth > MAX_DEPTH) this.fail('E_JSON_DEPTH', 'nesting too deep');
    this.ws();
    if (this.i >= this.n) this.fail();
    const c = this.s[this.i];
    if (c === '{') return this.object(depth);
    if (c === '[') return this.array(depth);
    if (c === '"') return this.string();
    if (c === '-' || (c >= '0' && c <= '9')) return this.number();
    for (const [lit, val] of [['true', true], ['false', false], ['null', null]]) {
      if (this.s.startsWith(lit, this.i)) { this.i += lit.length; return val; }
    }
    this.fail();
  }
  object(depth) {
    this.i++;
    const out = obj();
    this.ws();
    if (this.s[this.i] === '}') { this.i++; return out; }
    for (;;) {
      this.ws();
      if (this.s[this.i] !== '"') this.fail();
      const k = this.string();
      if (has(out, k)) this.fail('E_JSON_DUPLICATE_KEY', 'duplicate member name');
      this.ws();
      if (this.s[this.i] !== ':') this.fail();
      this.i++;
      out[k] = this.value(depth + 1);
      this.ws();
      if (this.i >= this.n) this.fail();
      const c = this.s[this.i++];
      if (c === ',') continue;
      if (c === '}') return out;
      this.i--; this.fail();
    }
  }
  array(depth) {
    this.i++;
    const out = [];
    this.ws();
    if (this.s[this.i] === ']') { this.i++; return out; }
    for (;;) {
      out.push(this.value(depth + 1));
      this.ws();
      if (this.i >= this.n) this.fail();
      const c = this.s[this.i++];
      if (c === ',') continue;
      if (c === ']') return out;
      this.i--; this.fail();
    }
  }
  hex4(at) {
    const t = this.s.slice(at, at + 4);
    if (!HEX4.test(t)) { this.i = at; this.fail(); }
    return parseInt(t, 16);
  }
  string() {
    const s = this.s;
    this.i++;
    let buf = '';
    for (;;) {
      if (this.i >= this.n) this.fail();
      const c = s[this.i];
      const cc = s.charCodeAt(this.i);
      if (c === '"') { this.i++; return buf; }
      if (c === '\\') {
        this.i++;
        if (this.i >= this.n) this.fail();
        const e = s[this.i];
        if (Object.prototype.hasOwnProperty.call(ESC, e)) { buf += ESC[e]; this.i++; continue; }
        if (e !== 'u') this.fail();
        const cu = this.hex4(this.i + 1);
        this.i += 5;
        if (cu >= 0xd800 && cu <= 0xdbff) {
          if (s.startsWith('\\u', this.i)) {
            const lo = this.hex4(this.i + 2);
            if (lo >= 0xdc00 && lo <= 0xdfff) { this.i += 6; buf += String.fromCharCode(cu, lo); continue; }
          }
          this.fail('E_JSON_LONE_SURROGATE', 'lone surrogate escape');
        }
        if (cu >= 0xdc00 && cu <= 0xdfff) this.fail('E_JSON_LONE_SURROGATE', 'lone surrogate escape');
        buf += String.fromCharCode(cu);
        continue;
      }
      if (cc < 0x20) this.fail();
      buf += c;
      this.i++;
    }
  }
  number() {
    NUM_RE.lastIndex = this.i;
    const m = NUM_RE.exec(this.s);
    if (!m || m[0].length === 0) this.fail();
    const lit = m[0];
    this.i += lit.length;
    if (m[1] === undefined && m[2] === undefined) {
      const b = BigInt(lit);
      if (b > BigInt(MAX_SAFE) || b < -BigInt(MAX_SAFE)) this.fail('E_JSON_NUMBER_RANGE', 'integer outside +/-(2^53-1)');
      return Number(lit);
    }
    const v = Number(lit);
    if (!Number.isFinite(v)) this.fail('E_JSON_NUMBER_RANGE', 'number overflows double');
    return v;
  }
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function parseJsonBytes(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : Buffer.from(bytes);
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) throw new GPError('E_JSON_SYNTAX', '', 'byte order mark not allowed');
  let text;
  try { text = UTF8.decode(b); } catch { throw new GPError('E_JSON_UTF8', '', 'input is not valid UTF-8'); }
  const p = new Parser(text);
  const v = p.value(1);
  p.ws();
  if (p.i !== p.n) p.fail();
  return v;
}

export function parseJson(text) {
  if (typeof text !== 'string') return parseJsonBytes(text);
  // Text from a JS string may itself contain lone surrogates; reject before encoding.
  if (!wellFormed(text)) throw new GPError('E_JSON_UTF8', '', 'input is not valid Unicode');
  return parseJsonBytes(Buffer.from(text, 'utf8'));
}

export function wellFormed(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
}

// --------------------------------------------------------------------------
// RFC 8785 JCS. For strings and numbers RFC 8785 *is* ECMAScript
// JSON.stringify, so the built-in serializer is the reference here.
// --------------------------------------------------------------------------

export function es6Number(x) {
  if (typeof x !== 'number') throw new GPError('E_JCS_TYPE', '', 'not a number');
  if (!Number.isFinite(x)) throw new GPError('E_JCS_NUMBER', '', 'NaN/Infinity not representable');
  return JSON.stringify(x);
}

function jcsString(s) {
  if (!wellFormed(s)) throw new GPError('E_JSON_LONE_SURROGATE', '', 'lone surrogate in string');
  return JSON.stringify(s);
}

export function jcs(v) {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') return es6Number(v);
  if (typeof v === 'string') return jcsString(v);
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  if (typeof v === 'object') {
    const keys = Object.keys(v).sort(); // default sort == UTF-16 code unit order
    return '{' + keys.map((k) => jcsString(k) + ':' + jcs(v[k])).join(',') + '}';
  }
  throw new GPError('E_JCS_TYPE', '', 'unsupported type ' + typeof v);
}

export const jcsBytes = (v) => Buffer.from(jcs(v), 'utf8');
export const sortKeys = (keys) => [...keys].sort();

// --------------------------------------------------------------------------
// strict unpadded base64url
// --------------------------------------------------------------------------

const B64U_RE = /^[A-Za-z0-9_-]*$/;
export const b64uEncode = (b) => Buffer.from(b).toString('base64url');

export function b64uDecode(s) {
  if (typeof s !== 'string' || !B64U_RE.test(s) || s.length % 4 === 1) throw new GPError('E_B64', '', 'not canonical unpadded base64url');
  const out = Buffer.from(s, 'base64url');
  if (b64uEncode(out) !== s) throw new GPError('E_B64', '', 'non-zero trailing bits in base64url');
  return out;
}

export function b64uIs(s, n) {
  try { return b64uDecode(s).length === n; } catch { return false; }
}

// --------------------------------------------------------------------------
// NFC + JSON Pointer helpers
// --------------------------------------------------------------------------

export const isNfc = (s) => s.normalize('NFC') === s;
export const ptrEscape = (s) => s.replace(/~/g, '~0').replace(/\//g, '~1');
export const ptrUnescape = (s) => s.replace(/~1/g, '/').replace(/~0/g, '~');

export function ptrSplit(ptr) {
  if (ptr === '') return [];
  if (!ptr.startsWith('/')) throw new GPError('E_POINTER', ptr, "JSON Pointer must start with '/'");
  return ptr.slice(1).split('/').map(ptrUnescape);
}

export function firstNonNfc(v, path = '') {
  if (typeof v === 'string') return isNfc(v) ? null : path;
  if (Array.isArray(v)) {
    for (let i = 0; i < v.length; i++) { const r = firstNonNfc(v[i], path + '/' + i); if (r !== null) return r; }
    return null;
  }
  if (isObj(v)) {
    for (const k of sortKeys(Object.keys(v))) {
      const p = path + '/' + ptrEscape(k);
      if (!isNfc(k)) return p;
      const r = firstNonNfc(v[k], p);
      if (r !== null) return r;
    }
  }
  return null;
}

// Deep copy into null-prototype objects (safe for any member name).
export function clone(v) {
  if (Array.isArray(v)) return v.map(clone);
  if (isObj(v)) { const o = obj(); for (const k of Object.keys(v)) o[k] = clone(v[k]); return o; }
  return v;
}

