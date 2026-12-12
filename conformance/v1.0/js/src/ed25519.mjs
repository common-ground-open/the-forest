// SPDX-License-Identifier: Apache-2.0
// Ed25519 via node:crypto (OpenSSL), wrapped with the grove-packet.v1
// verification policy so that results match the pure-Python verifier exactly:
//   E_KEY_INVALID      y >= p, or y does not decode to a curve point,
//                      or x = 0 with the sign bit set
//   E_KEY_SMALL_ORDER  A is one of the 8 torsion points
//   E_SIG_NONCANONICAL S >= L
//   E_SIG_INVALID      OpenSSL cofactorless verification fails
// OpenSSL's own handling of these edge cases is not relied upon.
import crypto from 'node:crypto';
import { GPError } from './codec.mjs';

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

function modpow(b, e, m) {
  let r = 1n; b %= m; if (b < 0n) b += m;
  while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; }
  return r;
}
const inv = (x) => modpow(x, P - 2n, P);
const D = ((-121665n * inv(121666n)) % P + P) % P;

function leToBig(buf) {
  let x = 0n;
  for (let i = buf.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(buf[i]);
  return x;
}

// The 8 torsion points (canonical encodings); cross-checked against the
// Python implementation's computed list by the 03-ed25519 vectors.
const SMALL_ORDER = new Set([
  '0100000000000000000000000000000000000000000000000000000000000000',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
]);

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function checkPublicKey(pub) {
  if (pub.length !== 32) throw new GPError('E_KEY_INVALID', '', 'public key must be 32 bytes');
  const v = leToBig(pub);
  const sign = v >> 255n;
  const y = v & ((1n << 255n) - 1n);
  if (y >= P) throw new GPError('E_KEY_INVALID', '', 'non-canonical public key encoding');
  const y2 = (y * y) % P;
  const x2 = (((y2 - 1n + P) % P) * inv((D * y2 + 1n) % P)) % P;
  if (x2 === 0n) {
    if (sign === 1n) throw new GPError('E_KEY_INVALID', '', 'x=0 with sign bit set');
  } else if (modpow(x2, (P - 1n) / 2n, P) !== 1n) {
    throw new GPError('E_KEY_INVALID', '', 'public key is not a curve point');
  }
  if (SMALL_ORDER.has(Buffer.from(pub).toString('hex'))) throw new GPError('E_KEY_SMALL_ORDER', '', 'small-order public key');
}

export function verify(pub, msg, sig) {
  checkPublicKey(pub);
  if (sig.length !== 64) throw new GPError('E_SIG_INVALID', '', 'signature must be 64 bytes');
  if (leToBig(sig.subarray(32)) >= L) throw new GPError('E_SIG_NONCANONICAL', '', 'S >= L');
  let key;
  try {
    key = crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, pub]), format: 'der', type: 'spki' });
  } catch {
    throw new GPError('E_KEY_INVALID', '', 'public key rejected by crypto provider');
  }
  if (!crypto.verify(null, msg, key, sig)) throw new GPError('E_SIG_INVALID', '', 'signature does not verify');
  return true;
}

export function privateKey(seed) {
  if (seed.length !== 32) throw new GPError('E_KEY_INVALID', '', 'seed must be 32 bytes');
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' });
}

export function publicKey(seed) {
  const der = crypto.createPublicKey(privateKey(seed)).export({ type: 'spki', format: 'der' });
  return Buffer.from(der.subarray(der.length - 32));
}

export const sign = (seed, msg) => Buffer.from(crypto.sign(null, msg, privateKey(seed)));
export const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
export const hmacSha256 = (k, b) => crypto.createHmac('sha256', k).update(b).digest();
export const randomBytes = (n) => crypto.randomBytes(n);
