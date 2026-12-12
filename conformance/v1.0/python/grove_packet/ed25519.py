# SPDX-License-Identifier: Apache-2.0
"""Pure-Python RFC 8032 Ed25519 (PureEdDSA) - standard library only.

Clean-room implementation from the equations in RFC 8032 section 5.1.
Not constant time: suitable for conformance testing and verification, not for
signing with long-lived production keys on shared hardware.

Verification policy (grove-packet.v1, mirrored exactly by the Node verifier):
  1. public key: y must be < p             else E_KEY_INVALID
  2. public key: must decode to a curve point (incl. x=0 & sign=1 rule)
                                           else E_KEY_INVALID
  3. public key: must not be of small order ([8]A != identity)
                                           else E_KEY_SMALL_ORDER
  4. signature S must be < L               else E_SIG_NONCANONICAL
  5. cofactorless check: encode([S]B - [k]A) == R bytes
                                           else E_SIG_INVALID
"""
import hashlib

from .errors import GPError

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _inv(x):
    return pow(x, P - 2, P)


def _recover_x(y, sign):
    """RFC 8032 5.1.3 decoding of x from y. Returns None if no such point."""
    if y >= P:
        return None
    x2 = (y * y - 1) * _inv(D * y * y + 1) % P
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


# Extended homogeneous coordinates (X:Y:Z:T), x=X/Z, y=Y/Z, xy=T/Z
IDENT = (0, 1, 1, 0)
_GY = 4 * _inv(5) % P
_GX = _recover_x(_GY, 0)
BASE = (_GX, _GY, 1, _GX * _GY % P)


def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(s, pt):
    q = IDENT
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _neg(pt):
    x, y, z, t = pt
    return ((P - x) % P, y, z, (P - t) % P)


def _eq(p, q):
    return (p[0] * q[2] - q[0] * p[2]) % P == 0 and (p[1] * q[2] - q[1] * p[2]) % P == 0


def encode_point(pt):
    x, y, z, _ = pt
    zi = _inv(z)
    x, y = x * zi % P, y * zi % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def decode_point(b):
    if len(b) != 32:
        return None
    v = int.from_bytes(b, "little")
    sign = v >> 255
    y = v & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def is_small_order(pt):
    return _eq(_mul(8, pt), IDENT)


def _h(*parts):
    h = hashlib.sha512()
    for x in parts:
        h.update(x)
    return h.digest()


def _expand(seed):
    if len(seed) != 32:
        raise GPError("E_KEY_INVALID", "", "seed must be 32 bytes")
    h = _h(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed):
    a, _ = _expand(seed)
    return encode_point(_mul(a, BASE))


def sign(seed, msg):
    a, prefix = _expand(seed)
    pub = encode_point(_mul(a, BASE))
    r = int.from_bytes(_h(prefix, msg), "little") % L
    rb = encode_point(_mul(r, BASE))
    k = int.from_bytes(_h(rb, pub, msg), "little") % L
    s = (r + k * a) % L
    return rb + int.to_bytes(s, 32, "little")


def check_public_key(pub):
    """Raise GPError unless pub is an acceptable Ed25519 public key."""
    if len(pub) != 32:
        raise GPError("E_KEY_INVALID", "", "public key must be 32 bytes")
    y = int.from_bytes(pub, "little") & ((1 << 255) - 1)
    if y >= P:
        raise GPError("E_KEY_INVALID", "", "non-canonical public key encoding")
    a = decode_point(pub)
    if a is None:
        raise GPError("E_KEY_INVALID", "", "public key is not a curve point")
    if is_small_order(a):
        raise GPError("E_KEY_SMALL_ORDER", "", "small-order public key")
    return a


def verify(pub, msg, sig):
    """Raise GPError on failure; return True on success."""
    a = check_public_key(pub)
    if len(sig) != 64:
        raise GPError("E_SIG_INVALID", "", "signature must be 64 bytes")
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        raise GPError("E_SIG_NONCANONICAL", "", "S >= L")
    k = int.from_bytes(_h(sig[:32], pub, msg), "little") % L
    r_check = _add(_mul(s, BASE), _neg(_mul(k, a)))
    if encode_point(r_check) != sig[:32]:
        raise GPError("E_SIG_INVALID", "", "signature does not verify")
    return True


def small_order_encodings():
    """All canonical encodings of the 8 torsion points (used to cross-check JS)."""
    # Find a point of exact order 8 by multiplying a random-ish point by L.
    out = set()
    y = 2
    while len(out) < 8:
        x = _recover_x(y, 0)
        y += 1
        if x is None:
            continue
        t = _mul(L, (x, y - 1, 1, x * (y - 1) % P))
        acc = IDENT
        for _ in range(8):
            out.add(encode_point(acc))
            acc = _add(acc, t)
    return sorted(out)
