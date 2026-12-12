// SPDX-License-Identifier: Apache-2.0
// Deterministic export guards. Patterns are ASCII-only, no `u` flag, and avoid
// \s \d \w \b so they match python/grove_packet/guards.py exactly.
import { GPError, b64uDecode, has, isObj, jcsBytes, parseJson, parseJsonBytes } from './codec.mjs';
import { MAX_PACKET_BYTES, strings, verifyObject } from './packet.mjs';

export const GUARD_ORDER = ['schema', 'no-local-uris', 'no-unsalted-hashes', 'secret-lint', 'audience-fixed', 'size'];

export const LOCAL_URI_PATTERNS = [
  ['file-scheme', /(?<![A-Za-z0-9+.-])file:/i],
  ['localhost', /(?<![A-Za-z0-9-])localhost(?![A-Za-z0-9-])/i],
  ['loopback-ip', /(?<![0-9.])127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?![0-9])|\[::1\]/],
  ['posix-path', /(?<![A-Za-z0-9_.:/~-])\/(?:home|Users|root|var|etc|tmp|opt|usr|mnt|private|Volumes|srv)\//],
  ['home-path', /(?<![A-Za-z0-9_])~\//],
  ['windows-path', /(?<![A-Za-z0-9])[A-Za-z]:\\/],
  ['unc-path', /(?<![A-Za-z0-9\\])\\\\[A-Za-z0-9._-]+\\/],
  ['local-row-id', /(?<![A-Za-z0-9_])(?:rowid|row_id|local_id|localid)[ \t]*[:=#][ \t]*[0-9]+/i],
];

export const UNSALTED_HASH_PATTERN =
  /(?<![0-9A-Fa-f])(?<!gp1:sha256:)(?:[0-9A-Fa-f]{128}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])/;

export const SECRET_PATTERNS = [
  ['cloud-access-key-id', /(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])/],
  ['private-key-block', /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/],
  ['vcs-token', /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36,}/],
  ['chat-token', /(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,}/],
  ['jwt', /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/],
  ['live-secret-key', /(?<![A-Za-z0-9])sk_live_[A-Za-z0-9]{16,}/],
  ['credential-assignment', /(?<![A-Za-z0-9_])(?:api[_-]?key|secret|token|passwd|password)[ \t]*[:=][ \t]*["']?[A-Za-z0-9_/+=.-]{8,}/i],
  ['us-ssn', /(?<![0-9-])(?!000|666|9[0-9][0-9])[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}(?![0-9-])/],
];

function contentStrings(p, disclosures) {
  const out = [];
  if (isObj(p)) {
    if (has(p, 'body')) out.push(...strings(p.body));
    if (has(p, 'ext')) out.push(...strings(p.ext));
  }
  for (const d of disclosures || []) {
    let arr;
    try { arr = parseJsonBytes(b64uDecode(d)); } catch (e) { if (e instanceof GPError) continue; throw e; }
    if (Array.isArray(arr) && arr.length === 3) out.push(...strings(arr.slice(1)));
  }
  return out;
}

export function scan(strs, patterns) {
  const hits = new Set();
  for (const s of strs) for (const [name, rx] of patterns) if (rx.test(s)) hits.add(name);
  return [...hits].sort();
}

export function runGuards(text, context, disclosures) {
  const failed = new Set();
  const detail = {};
  let p;
  try { p = parseJson(text); } catch (e) {
    if (e instanceof GPError) return { failed: ['schema'], detail: { schema: e.code } };
    throw e;
  }
  try { verifyObject(p, disclosures); } catch (e) {
    if (!(e instanceof GPError)) throw e;
    failed.add('schema'); detail.schema = e.code;
  }
  const strs = contentStrings(p, disclosures);
  let h = scan(strs, LOCAL_URI_PATTERNS);
  if (h.length) { failed.add('no-local-uris'); detail['no-local-uris'] = h; }
  if (strs.some((s) => UNSALTED_HASH_PATTERN.test(s))) failed.add('no-unsalted-hashes');
  h = scan(strs, SECRET_PATTERNS);
  if (h.length) { failed.add('secret-lint'); detail['secret-lint'] = h; }
  const aud = isObj(p) && has(p, 'audience') ? p.audience : null;
  const want = context && isObj(context) && has(context, 'audience') ? context.audience : null;
  const ok = isObj(aud) && isObj(want)
    && aud.grove === want.grove
    && typeof aud.ring === 'number' && typeof want.ring === 'number' && aud.ring === want.ring
    && Object.keys(aud).length === 2 && has(aud, 'grove') && has(aud, 'ring');
  if (!ok) failed.add('audience-fixed');
  try { if (jcsBytes(p).length > MAX_PACKET_BYTES) failed.add('size'); } catch { failed.add('size'); }
  return { failed: GUARD_ORDER.filter((g) => failed.has(g)), detail };
}
