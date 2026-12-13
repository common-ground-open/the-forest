# SPDX-License-Identifier: Apache-2.0
"""grove-packet.v1 (Draft 0.2) reference core for the v1.2 Conformance Delta Pack.

Python 3.9+ standard library only. Self-contained: it carries the v1.1 core
(strict JSON, JCS, pure-Python Ed25519 with the RFC-0001 section 4.7 policy,
Intake engine) and adds the four v1.2 areas:

  * fork quarantine and identical-resend acks (section 4.9, Q8)
  * gp-pred-v1 detector catalog and evidence tiers (section 10)
  * Vault AEAD_AES_256_GCM records, pure-Python AES-256-GCM (section 8.4, RFC 5116)
  * RFC 9162 Merkle trees, proofs and signed Ring 2 checkpoints (section 4.10)

Source is ASCII only; non-ASCII text uses escapes.
"""
import base64
import copy
import hashlib
import hmac
import json
import re
import unicodedata

SAFE_INT = 2 ** 53 - 1
GP = "grove-packet.v1"
PREFIX_SIG = b"grove-packet.v1/sig\n"
PREFIX_GENESIS = b"grove-packet.v1/genesis\n"
PREFIX_LOG = b"grove-packet.v1/log\n"
PREFIX_EPOCH = b"grove-packet.v1/epoch\n"
MAX_PACKET = 65536
ROLES = ("approver", "keeper", "steward", "verifier")
CORE_KINDS = ("approval", "decision", "evidence", "intent", "key", "pin", "receipt", "revoke")


PREFIX_VAULT = b"grove-packet.v1/vault\n"
PREFIX_CHECKPOINT = b"grove-packet.v1/checkpoint\n"
PREFIX_DRBG = b"grove-packet.v1/test-drbg\n"


class GPError(Exception):
    def __init__(self, code, detail="", ack=None):
        Exception.__init__(self, code + (": " + detail if detail else ""))
        self.code = code
        self.detail = detail
        self.ack = ack  # set for an identical resend: the original log entry


# --------------------------------------------------------------------------
# base64url (strict canonical, RFC 4648 section 5, no padding)
# --------------------------------------------------------------------------
_B64 = re.compile(r"[A-Za-z0-9_-]*")


def b64e(b):
    return base64.urlsafe_b64encode(bytes(b)).rstrip(b"=").decode("ascii")


def b64d(s, code="E_B64"):
    if not isinstance(s, str) or not _B64.fullmatch(s) or len(s) % 4 == 1:
        raise GPError(code, "non-canonical base64url")
    b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64e(b) != s:
        raise GPError(code, "non-canonical base64url")
    return b


def sha256(b):
    return hashlib.sha256(b).digest()


# --------------------------------------------------------------------------
# gp-json-v1: strict JSON profile
# --------------------------------------------------------------------------
def _norm_number(v):
    """Apply the number rules to an already-parsed number."""
    if isinstance(v, bool):
        return v
    if isinstance(v, int):
        if abs(v) > SAFE_INT:
            raise GPError("E_JSON_NUMBER", "integer beyond 2^53-1")
        return v
    if v != v or v in (float("inf"), float("-inf")):
        raise GPError("E_JSON_NUMBER", "non-finite")
    if v.is_integer():
        if abs(v) > SAFE_INT:
            raise GPError("E_JSON_NUMBER", "integer beyond 2^53-1")
        return int(v)
    return v


def _check_str(s):
    for ch in s:
        if "\ud800" <= ch <= "\udfff":
            raise GPError("E_JSON_SURROGATE")
    if not unicodedata.is_normalized("NFC", s):
        raise GPError("E_JSON_NFC")


def validate_value(v):
    """Walk a parsed value: NFC strings, no lone surrogates, safe numbers.
    Returns a normalised copy (integral floats become ints)."""
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            if not isinstance(k, str):
                raise GPError("E_JSON")
            _check_str(k)
            out[k] = validate_value(x)
        return out
    if isinstance(v, list):
        return [validate_value(x) for x in v]
    if isinstance(v, str):
        _check_str(v)
        return v
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return _norm_number(v)
    raise GPError("E_JSON")


def _pairs(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise GPError("E_JSON_DUP")
    return dict(pairs)


def _pconst(_s):
    raise GPError("E_JSON_NUMBER", "non-finite")


def parse_json(data):
    """Strict parse of UTF-8 bytes (or str) per gp-json-v1."""
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            raise GPError("E_JSON", "invalid UTF-8")
    else:
        text = data
    try:
        v = json.loads(text, object_pairs_hook=_pairs, parse_constant=_pconst,
                       parse_int=lambda s: _norm_number(int(s)),
                       parse_float=lambda s: _norm_number(float(s)))
    except GPError:
        raise
    except (ValueError, RecursionError) as e:
        raise GPError("E_JSON", str(e)[:60])
    return validate_value(v)


# --------------------------------------------------------------------------
# JCS (RFC 8785)
# --------------------------------------------------------------------------
def _es_number(v):
    """ECMAScript Number::toString for a finite double (RFC 8785 section 3.2.2.3)."""
    if v == 0:
        return "0"
    if v < 0:
        return "-" + _es_number(-v)
    r = repr(float(v))
    if "e" in r:
        mant, ex = r.split("e")
        ex = int(ex)
    else:
        mant, ex = r, 0
    if "." in mant:
        ip, fp = mant.split(".")
    else:
        ip, fp = mant, ""
    digits = (ip + fp).lstrip("0")
    lead = len(ip + fp) - len((ip + fp).lstrip("0"))
    n = len(ip) - lead + ex  # decimal point position relative to digits
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + digits
    e = n - 1
    es = ("+" if e >= 0 else "-") + str(abs(e))
    if k == 1:
        return digits + "e" + es
    return digits[0] + "." + digits[1:] + "e" + es


_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _jcs_str(s):
    out = ['"']
    for ch in s:
        if ch in _ESC:
            out.append(_ESC[ch])
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16key(s):
    return s.encode("utf-16-be")


def _jcs(v, out):
    if v is None:
        out.append("null")
    elif v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif isinstance(v, int):
        if abs(v) > SAFE_INT:
            raise GPError("E_JSON_NUMBER")
        out.append(str(v))
    elif isinstance(v, float):
        out.append(_es_number(_norm_number(v)) if not v.is_integer() else str(_norm_number(v)))
    elif isinstance(v, str):
        out.append(_jcs_str(v))
    elif isinstance(v, list):
        out.append("[")
        for i, x in enumerate(v):
            if i:
                out.append(",")
            _jcs(x, out)
        out.append("]")
    elif isinstance(v, dict):
        out.append("{")
        for i, k in enumerate(sorted(v.keys(), key=_utf16key)):
            if i:
                out.append(",")
            out.append(_jcs_str(k))
            out.append(":")
            _jcs(v[k], out)
        out.append("}")
    else:
        raise GPError("E_JSON", "unsupported type")


def jcs(v):
    out = []
    _jcs(v, out)
    return "".join(out).encode("utf-8")


# --------------------------------------------------------------------------
# gp-time-v1
# --------------------------------------------------------------------------
_TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")


def check_time(s):
    m = _TIME.fullmatch(s) if isinstance(s, str) else None
    if not m:
        raise GPError("E_TIME")
    y, mo, d, h, mi, se = (int(x) for x in m.groups())
    leap = (y % 4 == 0 and y % 100 != 0) or y % 400 == 0
    dim = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if y < 1 or not 1 <= mo <= 12 or not 1 <= d <= dim[mo - 1] or h > 23 or mi > 59 or se > 59:
        raise GPError("E_TIME")
    return s


# --------------------------------------------------------------------------
# Ed25519 (RFC 8032), strict
# --------------------------------------------------------------------------
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
_GY = (4 * pow(5, P - 2, P)) % P


def _recover_x(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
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


_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)
IDENT = (0, 1, 1, 0)


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(s, p):
    q = IDENT
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _enc(p):
    zi = pow(p[2], P - 2, P)
    x, y = p[0] * zi % P, p[1] * zi % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _is_ident(p):
    return p[0] % P == 0 and (p[1] - p[2]) % P == 0


def decode_point_strict(b):
    """Return the point, or raise E_KEY_INVALID / E_KEY_SMALL_ORDER."""
    if len(b) != 32:
        raise GPError("E_KEY_ENCODING")
    n = int.from_bytes(b, "little")
    sign = n >> 255
    y = n & ((1 << 255) - 1)
    if y >= P:
        raise GPError("E_KEY_INVALID", "non-canonical y")
    x = _recover_x(y, sign)
    if x is None:
        raise GPError("E_KEY_INVALID", "not on curve / non-canonical")
    pt = (x, y, 1, x * y % P)
    if _is_ident(_mul(8, pt)):
        raise GPError("E_KEY_SMALL_ORDER")
    return pt


def _h(b):
    return int.from_bytes(hashlib.sha512(b).digest(), "little")


def ed_public(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _enc(_mul(a, G))


def ed_sign(seed, msg):
    if len(seed) != 32:
        raise GPError("E_KEY_ENCODING")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    A = _enc(_mul(a, G))
    r = _h(h[32:] + msg) % L
    R = _enc(_mul(r, G))
    k = _h(R + A + msg) % L
    S = (r + k * a) % L
    return R + int.to_bytes(S, 32, "little")


def ed_verify(pub, msg, sig):
    """Strict verification. Returns None or raises the precise error code."""
    A = decode_point_strict(pub)
    if len(sig) != 64:
        raise GPError("E_SIG_ENCODING")
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        raise GPError("E_SIG_MALLEABLE")
    k = _h(sig[:32] + pub + msg) % L
    negA = (P - A[0], A[1], A[2], P - A[3])
    Rp = _add(_mul(S, G), _mul(k, negA))
    if _enc(Rp) != sig[:32]:
        raise GPError("E_SIG")


# --------------------------------------------------------------------------
# keys, packets
# --------------------------------------------------------------------------
def parse_key(s):
    if not isinstance(s, str) or not s.startswith("ed25519:"):
        raise GPError("E_KEY_ENCODING")
    b = b64d(s[8:], "E_KEY_ENCODING")
    if len(b) != 32:
        raise GPError("E_KEY_ENCODING")
    return b


def key_str(pub):
    return "ed25519:" + b64e(pub)


def check_key(s):
    pub = parse_key(s)
    decode_point_strict(pub)
    return pub


def packet_digest(p):
    return sha256(jcs({k: v for k, v in p.items() if k not in ("id", "sig")}))


def packet_id(p):
    return "gp1:sha256:" + packet_digest(p).hex()


def sign_packet(p, seed):
    q = {k: v for k, v in p.items() if k not in ("id", "sig")}
    q["issuer"] = dict(q.get("issuer", {}))
    q["issuer"]["key"] = key_str(ed_public(seed))
    d = packet_digest(q)
    q["id"] = "gp1:sha256:" + d.hex()
    q["sig"] = {"alg": "Ed25519", "value": b64e(ed_sign(seed, PREFIX_SIG + d))}
    return q


def _closed(obj, allowed, required, code="E_SCHEMA"):
    if not isinstance(obj, dict):
        raise GPError(code, "object expected")
    for k in obj:
        if k not in allowed:
            raise GPError(code, "unknown member " + k)
    for k in required:
        if k not in obj:
            raise GPError(code, "missing member " + k)


def _is_id(s):
    return isinstance(s, str) and 0 < len(s) <= 64


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _check_sd(v):
    if isinstance(v, dict):
        if "_sd" in v:
            sd = v["_sd"]
            if not isinstance(sd, list) or len(sd) == 0 or len(sd) % 4:
                raise GPError("E_SCHEMA", "_sd size")
            for x in sd:
                if len(b64d(x, "E_SCHEMA")) != 32:
                    raise GPError("E_SCHEMA", "_sd digest")
            if sorted(sd) != sd or len(set(sd)) != len(sd):
                raise GPError("E_SCHEMA", "_sd order")
        for x in v.values():
            _check_sd(x)
    elif isinstance(v, list):
        for x in v:
            _check_sd(x)


def _collect_sd(v, acc):
    if isinstance(v, dict):
        for x in v.get("_sd", []) if isinstance(v.get("_sd"), list) else []:
            acc.add(x)
        for x in v.values():
            _collect_sd(x, acc)
    elif isinstance(v, list):
        for x in v:
            _collect_sd(x, acc)
    return acc


TOP_ALLOWED = ("gp", "id", "kind", "issuer", "audience", "issued_at", "chain", "refs",
               "body", "sd", "provenance", "ext", "sig")
TOP_REQUIRED = ("gp", "id", "kind", "issuer", "audience", "issued_at", "chain", "body",
                "provenance", "sig")
_XKIND = re.compile(r"x-[a-z0-9.-]+/[a-z0-9._-]+")


def check_schema(p):
    """Structural, state-free checks (verification order steps 1-2)."""
    if not isinstance(p, dict):
        raise GPError("E_SCHEMA")
    if len(jcs(p)) > MAX_PACKET:
        raise GPError("E_SIZE")
    iss = p.get("issuer")
    if isinstance(iss, dict) and "role" in iss:
        raise GPError("E_ROLE_UNENROLLED", "self-asserted issuer.role")
    _closed(p, TOP_ALLOWED, TOP_REQUIRED)
    if p["gp"] != GP:
        raise GPError("E_SCHEMA", "gp")
    kind = p["kind"]
    if not isinstance(kind, str) or not (kind in CORE_KINDS or _XKIND.fullmatch(kind)):
        raise GPError("E_SCHEMA", "kind")
    _closed(iss, ("key",), ("key",))
    _closed(p["audience"], ("grove", "ring", "epoch"), ("grove", "ring", "epoch"))
    ch = p["chain"]
    _closed(ch, ("seq", "prev"), ("seq", "prev"))
    if not _is_int(ch["seq"]) or ch["seq"] < 0 or not (ch["prev"] is None or isinstance(ch["prev"], str)):
        raise GPError("E_SCHEMA", "chain")
    _closed(p["sig"], ("alg", "value"), ("alg", "value"))
    check_time(p["issued_at"])
    if not isinstance(p["provenance"], dict) or not isinstance(p["body"], dict):
        raise GPError("E_SCHEMA")
    if "refs" in p:
        if not isinstance(p["refs"], list):
            raise GPError("E_SCHEMA")
        for r in p["refs"]:
            _closed(r, ("rel", "id"), ("rel", "id"))
    if "ext" in p:
        if not isinstance(p["ext"], dict) or any(not k.startswith("x-") for k in p["ext"]):
            raise GPError("E_SCHEMA", "ext")
    _check_sd(p["body"])
    has_sd = bool(_collect_sd(p["body"], set()))
    if has_sd and p.get("sd") != {"alg": "sha-256"}:
        raise GPError("E_SCHEMA", "sd")
    _check_body(kind, p["body"])


def _check_body(kind, b):
    if kind == "key":
        op = b.get("op")
        if op == "enroll":
            _closed(b, ("op", "member_id", "device_id", "key", "roles", "effective_at"),
                    ("op", "member_id", "device_id", "key", "roles", "effective_at"))
            _check_roles(b["roles"])
            if not _is_id(b["member_id"]) or not _is_id(b["device_id"]):
                raise GPError("E_SCHEMA", "ids")
            parse_key(b["key"])
        elif op == "retire":
            _closed(b, ("op", "key", "reason", "effective_at"), ("op", "key", "reason", "effective_at"))
            if b["reason"] not in ("retired", "key_compromise"):
                raise GPError("E_SCHEMA", "reason")
            parse_key(b["key"])
        elif op == "rotate":
            _closed(b, ("op", "key", "new_key", "effective_at"), ("op", "key", "new_key", "effective_at"))
            parse_key(b["key"])
            parse_key(b["new_key"])
        else:
            raise GPError("E_SCHEMA", "key op")
        if not _is_int(b["effective_at"]) or b["effective_at"] < 0:
            raise GPError("E_SCHEMA", "effective_at")
    elif kind == "intent":
        _closed(b, ("hand", "op", "target", "expect", "to", "because"), ("hand", "op", "target"))
        if not isinstance(b["hand"], str) or not isinstance(b["op"], str) or not isinstance(b["target"], dict):
            raise GPError("E_SCHEMA", "intent")
    elif kind == "approval":
        _closed(b, ("intent", "guards", "side_effects", "outcome"), ("intent", "outcome"))
        if not isinstance(b["intent"], str) or b["outcome"] not in ("approve", "abort"):
            raise GPError("E_SCHEMA", "approval")
    elif kind == "evidence":
        tier = b.get("tier")
        if tier not in ("contract", "probe", "field"):
            raise GPError("E_SCHEMA", "tier")
        if tier == "field":
            for k in ("source", "entity", "key", "field"):
                if not isinstance(b.get(k), str):
                    raise GPError("E_SCHEMA", "field evidence")
    elif kind == "receipt":
        if not isinstance(b.get("claim"), str) or b.get("verdict") not in (
                "falsified_in_validation", "survived_validation", "inconclusive"):
            raise GPError("E_SCHEMA", "receipt")


def _check_roles(r):
    if not isinstance(r, list) or not r or any(x not in ROLES for x in r) or sorted(set(r)) != r:
        raise GPError("E_SCHEMA", "roles")


def verify_packet_crypto(p):
    """Steps 3-5: sig.alg, id, key encoding, signature. Returns raw public key."""
    if p["sig"]["alg"] != "Ed25519":
        raise GPError("E_SIG_ALG")
    d = packet_digest(p)
    if p["id"] != "gp1:sha256:" + d.hex():
        raise GPError("E_ID")
    pub = parse_key(p["issuer"]["key"])
    decode_point_strict(pub)
    sig = b64d(p["sig"]["value"], "E_SIG_ENCODING")
    if len(sig) != 64:
        raise GPError("E_SIG_ENCODING")
    ed_verify(pub, PREFIX_SIG + d, sig)
    return pub


# --------------------------------------------------------------------------
# match tags, epochs, disclosures
# --------------------------------------------------------------------------
def check_pointer(path):
    if not isinstance(path, str) or "\x00" in path:
        raise GPError("E_MATCH_PATH")
    if path != "" and not path.startswith("/"):
        raise GPError("E_MATCH_PATH")
    if re.search(r"~(?![01])", path):
        raise GPError("E_MATCH_PATH")
    try:
        _check_str(path)
    except GPError:
        raise GPError("E_MATCH_PATH")
    return path


def match_frame(path, value):
    check_pointer(path)
    return path.encode("utf-8") + b"\x00" + jcs(value)


def match_tag(key, path, value):
    if len(key) != 32:
        raise GPError("E_KEY_ENCODING", "match key must be 32 bytes")
    return b64e(hmac.new(key, match_frame(path, value), hashlib.sha256).digest())


def epoch_commit(epoch_id, key):
    return b64e(sha256(PREFIX_EPOCH + epoch_id.encode("utf-8") + b"\x00" + key))


def make_disclosure(salt, name, value):
    return b64e(jcs([b64e(salt), name, value]))


def disclosure_digest(disc):
    return b64e(sha256(disc.encode("ascii")))


def open_disclosure(disc):
    raw = b64d(disc, "E_DISCLOSURE")
    try:
        v = parse_json(raw)
    except GPError:
        raise GPError("E_DISCLOSURE")
    if (not isinstance(v, list) or len(v) != 3 or not isinstance(v[1], str)
            or jcs(v) != raw):
        raise GPError("E_DISCLOSURE")
    if len(b64d(v[0], "E_DISCLOSURE")) != 16:
        raise GPError("E_DISCLOSURE")
    return v[1], v[2]


# --------------------------------------------------------------------------
# gp-render-v1
# --------------------------------------------------------------------------
def _render_esc(s):
    out = []
    for ch in s:
        o = ord(ch)
        if ch in _ESC:
            out.append(_ESC[ch])
        elif o < 0x20 or 0x7F <= o <= 0x9F or o in (0x2028, 0x2029) \
                or 0x202A <= o <= 0x202E or 0x2066 <= o <= 0x2069:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    return "".join(out)


def _ptr_seg(k):
    return k.replace("~", "~0").replace("/", "~1")


def _render_leaves(v, ptr, lines):
    if isinstance(v, dict):
        if not v:
            lines.append(_render_esc(ptr) + " = {}")
        for k in sorted(v.keys(), key=_utf16key):
            if k == "_sd":
                lines.append(_render_esc(ptr + "/_sd") + " = [withheld]")
            else:
                _render_leaves(v[k], ptr + "/" + _ptr_seg(k), lines)
    elif isinstance(v, list):
        if not v:
            lines.append(_render_esc(ptr) + " = []")
        for i, x in enumerate(v):
            _render_leaves(x, ptr + "/" + str(i), lines)
    elif isinstance(v, str):
        lines.append(_render_esc(ptr) + ' = "' + _render_esc(v) + '"')
    else:
        lines.append(_render_esc(ptr) + " = " + jcs(v).decode("utf-8"))


def render(p):
    if not isinstance(p, dict) or not isinstance(p.get("id"), str) or not isinstance(p.get("kind"), str):
        raise GPError("E_SCHEMA", "render needs id and kind")
    lines = ["<<<gp-render-v1 id=" + _render_esc(p["id"]) + " kind=" + _render_esc(p["kind"])]
    q = {k: v for k, v in p.items() if k not in ("id", "sig")}
    _render_leaves(q, "", lines)
    lines.append(">>>")
    return ("\n".join(lines) + "\n").encode("utf-8")


# --------------------------------------------------------------------------
# Genesis
# --------------------------------------------------------------------------
GEN_ALLOWED = ("gp_genesis", "name", "ring", "created_at", "kinds", "members", "keeper_quorum",
               "epoch", "erasable")


def verify_genesis(g):
    g = validate_value(g)
    _closed(g, ("config", "sigs"), ("config", "sigs"))
    cfg = g["config"]
    _closed(cfg, GEN_ALLOWED, GEN_ALLOWED)
    if cfg["gp_genesis"] != GP or not _is_int(cfg["ring"]) or not 0 <= cfg["ring"] <= 3:
        raise GPError("E_SCHEMA", "genesis")
    check_time(cfg["created_at"])
    if not isinstance(cfg["kinds"], list) or not isinstance(cfg["erasable"], list):
        raise GPError("E_SCHEMA", "genesis lists")
    _closed(cfg["epoch"], ("id", "pack", "commit"), ("id", "pack", "commit"))
    if len(b64d(cfg["epoch"]["commit"], "E_SCHEMA")) != 32:
        raise GPError("E_SCHEMA", "commit")
    keys, devs = set(), set()
    keeper_devs = {}
    if not isinstance(cfg["members"], list) or not cfg["members"]:
        raise GPError("E_SCHEMA", "members")
    for m in cfg["members"]:
        _closed(m, ("member_id", "device_id", "key", "roles"), ("member_id", "device_id", "key", "roles"))
        _check_roles(m["roles"])
        if not _is_id(m["member_id"]) or not _is_id(m["device_id"]):
            raise GPError("E_SCHEMA", "ids")
        check_key(m["key"])
        if m["key"] in keys or m["device_id"] in devs:
            raise GPError("E_KEY_DUPLICATE")
        keys.add(m["key"])
        devs.add(m["device_id"])
        if "keeper" in m["roles"]:
            keeper_devs[m["key"]] = m["member_id"]
    q = cfg["keeper_quorum"]
    if not _is_int(q) or q < 2 or q >= len(set(keeper_devs.values())):
        raise GPError("E_GENESIS_QUORUM", "quorum must be >= 2 and < distinct keeper members")
    d = sha256(jcs(cfg))
    signers = set()
    seen = set()
    if not isinstance(g["sigs"], list):
        raise GPError("E_SCHEMA")
    for s in g["sigs"]:
        _closed(s, ("key", "value"), ("key", "value"))
        if s["key"] not in keeper_devs or s["key"] in seen:
            raise GPError("E_GENESIS_SIG", "signer is not a listed genesis keeper")
        seen.add(s["key"])
        try:
            ed_verify(parse_key(s["key"]), PREFIX_GENESIS + d, b64d(s["value"], "E_SIG_ENCODING"))
        except GPError:
            raise GPError("E_GENESIS_SIG")
        signers.add(keeper_devs[s["key"]])
    if len(signers) < q:
        raise GPError("E_GENESIS_QUORUM", "too few distinct keeper members signed")
    return cfg, d


def sign_genesis(cfg, seeds):
    d = sha256(jcs(cfg))
    return {"config": cfg, "sigs": [{"key": key_str(ed_public(s)),
                                     "value": b64e(ed_sign(s, PREFIX_GENESIS + d))} for s in seeds]}


# --------------------------------------------------------------------------
# Grove engine (Intake + registry Reconciler projection)
# --------------------------------------------------------------------------
def drbg_take(vault, n):
    """Deterministic TEST byte source for vault data keys and nonces.

    Real Intakes MUST draw data keys and nonces from a CSPRNG (RFC-0001 8.1).
    The conformance vectors need reproducible bytes, so a test vault carries
    a public 'drbg' seed and counter. Never use this outside test fixtures."""
    out = b""
    while len(out) < n:
        c = vault["drbg_counter"]
        out += sha256(PREFIX_DRBG + b64d(vault["drbg"]) + int.to_bytes(c, 8, "big"))
        vault["drbg_counter"] = c + 1
    return out[:n]


class Grove:
    """mode='intake': disclosures + vault available, annotations computed.
    mode='replay': annotations taken from the recorded log, no vault.

    A vault with a 'drbg' member is an AEAD vault (v1.2): disclosures are
    sealed under per-disclosure AES-256-GCM data keys (section 8.1/8.4).
    A vault with a 'data' member is the v1.1 plaintext test vault."""

    def __init__(self, genesis, vault=None, mode="intake"):
        cfg, d = verify_genesis(genesis)
        self.cfg = cfg
        self.mode = mode
        self.grove = "grove:sha256:" + d.hex()
        self.head = d
        self.log_size = 0
        self.epoch = cfg["epoch"]["id"]
        self.epochs = {self.epoch: {"commit": cfg["epoch"]["commit"], "from": 0, "until": None}}
        self.registry = {}
        for m in cfg["members"]:
            self.registry[m["key"]] = {"member_id": m["member_id"], "device_id": m["device_id"],
                                       "roles": list(m["roles"]), "from": 0, "until": None,
                                       "reason": None, "compromised_from": None}
        self.chains = {}
        self.chain_ids = {}     # key -> {seq: packet id} of accepted chain packets
        self.successor = {}     # key -> key it rotated to
        self.packet_bytes = {}  # packet id -> JCS bytes (identical-resend detection)
        self.entries = []       # log index -> JCS(entry_i) bytes (RFC 9162 leaves)
        self.by_key = {}
        self.ids = []
        self.intents = {}
        self.contracts = {}
        self.erasable = {}
        self.tainted = []
        self.quarantine = {}
        self.vault = copy.deepcopy(vault) if vault is not None else None
        if mode == "intake":
            self._vault_check(self.epoch, cfg["epoch"]["commit"])

    # ---- helpers
    def _aead(self):
        return self.vault is not None and "drbg" in self.vault

    def _vault_check(self, epoch, commit):
        k = (self.vault or {}).get("match_keys", {}).get(epoch)
        if k is None or epoch_commit(epoch, b64d(k)) != commit:
            raise GPError("E_EPOCH_KEY_MISMATCH")

    def _vault_disclosure(self, dg):
        if self._aead():
            return vault_open_record(self.vault["records"][dg], self.vault["data_keys"].get(dg))
        return self.vault["data"][dg]

    def _active(self, key, idx):
        r = self.registry.get(key)
        if r is None or idx < r["from"]:
            return None
        if r["until"] is not None and idx >= r["until"]:
            return None
        return r

    def _members_with(self, role, idx):
        return {r["member_id"] for k, r in self.registry.items()
                if self._active(k, idx) and role in r["roles"]}

    def quarantined(self, key):
        """The open quarantine record covering this key, or None."""
        for fk in sorted(self.quarantine):
            q = self.quarantine[fk]
            if q["cleared_at"] is None and key in q["keys"]:
                return fk
        return None

    def _snapshot(self):
        return copy.deepcopy({k: v for k, v in self.__dict__.items() if k not in ("cfg",)})

    def _restore(self, s):
        self.__dict__.update(s)

    def state(self):
        st = {
            "v": "gp-state-v1", "grove": self.grove, "log_size": self.log_size,
            "head": self.head.hex(), "epoch": self.epoch, "epochs": self.epochs,
            "registry": self.registry, "intents": self.intents, "erasable": self.erasable,
            "tainted": sorted(self.tainted), "entities": {}, "discrepancies": [], "claims": {},
        }
        # v1.2: present only once a fork has been recorded, so every v1.1
        # state_hash is unchanged for logs without forks.
        if self.quarantine:
            st["quarantine"] = self.quarantine
        return st

    def state_hash(self):
        return sha256(jcs(self.state())).hex()

    def merkle_root(self, size=None):
        return mth(self.entries[:self.log_size if size is None else size])

    # ---- intake
    def submit(self, entry):
        snap = self._snapshot()
        try:
            return self._submit(entry)
        except GPError:
            self._restore(snap)
            raise

    def _required_role(self, p, signer, idx):
        kind, b = p["kind"], p["body"]
        if kind in ("decision", "pin"):
            return ("steward",)
        if kind == "intent":
            return ("steward", "keeper") if b["hand"].startswith("grove:") else ("steward",)
        if kind == "evidence":
            return ("verifier",) if b["tier"] == "probe" else ("steward",)
        if kind == "receipt":
            return ("verifier",)
        if kind == "approval":
            it = self.intents.get(b["intent"])
            if it is None:
                raise GPError("E_REF", "unknown intent")
            return ("keeper",) if it["hand"].startswith("grove:") else ("approver",)
        if kind == "key":
            tgt = self.registry.get(b["key"])
            if b["op"] == "retire" and tgt is not None and tgt["member_id"] == signer["member_id"]:
                return None  # a member may always retire their own device
            if b["op"] == "rotate" and b["key"] == p["issuer"]["key"]:
                return None  # a device may rotate itself
            return ("keeper",)
        return None  # revoke, x- kinds: any enrolled role

    def _submit(self, entry):
        idx = self.log_size
        p = validate_value(entry["packet"])
        check_schema(p)                                   # steps 1-2
        if p["kind"] not in self.cfg["kinds"]:            # step 3
            raise GPError("E_KIND")
        verify_packet_crypto(p)                           # steps 4-5
        key = p["issuer"]["key"]
        pid = p["id"]
        if pid in self.packet_bytes:                      # identical resend (4.9)
            if jcs(p) == self.packet_bytes[pid]:
                i = self.ids.index(pid)
                raise GPError("E_CHAIN", "identical resend: original ack returned",
                              ack={"log_index": i, "packet": pid})
            raise GPError("E_CHAIN", "duplicate id with different signature bytes")
        r = self.registry.get(key)                        # step 6
        if r is None or idx < r["from"]:
            raise GPError("E_ROLE_UNENROLLED", "key not enrolled")
        if r["until"] is not None and idx >= r["until"]:
            raise GPError("E_KEY_REVOKED")
        if self.quarantined(key) is not None:
            b = p["body"]
            if p["kind"] == "key" and b.get("op") == "rotate" and b.get("key") == key:
                raise GPError("E_QUARANTINE_SURVIVES_ROTATE")
            raise GPError("E_KEY_QUARANTINED")
        need = self._required_role(p, r, idx)
        if need is not None and not any(x in r["roles"] for x in need):
            raise GPError("E_ROLE_UNENROLLED", "role not enrolled for this kind")
        aud = p["audience"]                               # step 7
        if aud["grove"] != self.grove or aud["ring"] != self.cfg["ring"]:
            raise GPError("E_AUDIENCE")
        if aud["epoch"] != self.epoch:
            raise GPError("E_EPOCH_MISMATCH")
        last = self.chains.get(key)                       # step 8
        seq = p["chain"]["seq"]
        seen = self.chain_ids.get(key, {})
        fork_with = None
        if last is not None and seq <= last[0] and seq in seen:
            fork_with = seen[seq]                         # same key + seq, different id
        else:
            exp_seq, exp_prev = (0, None) if last is None else (last[0] + 1, last[1])
            if seq < exp_seq or p["chain"]["prev"] != exp_prev:
                raise GPError("E_CHAIN")
        discs = {}                                        # step 9
        sd_all = _collect_sd(p["body"], set())
        for disc in entry.get("disclosures", []):
            name, value = open_disclosure(disc)
            dg = disclosure_digest(disc)
            if dg not in sd_all or dg in discs:
                raise GPError("E_DISCLOSURE")
            discs[dg] = (name, value, disc)
        annot = {}
        if fork_with is not None:
            self._fork(p, r, key, seq, fork_with, idx, entry, annot)
        else:                                             # step 10
            member = r["member_id"]
            kind, b = p["kind"], p["body"]
            if kind == "key":
                self._key(p, b, r, idx)
            elif kind == "intent":
                self._intent(p, b, member, idx)
            elif kind == "approval":
                self._approval(p, b, member, idx, entry, annot)
            elif kind == "evidence":
                if b["tier"] == "contract":
                    self.contracts[p["id"]] = member
                elif b["tier"] == "field" and (b["entity"] + "." + b["field"]) in self.cfg["erasable"]:
                    self._erasable_field(p, b, discs, idx, entry, annot)
            elif kind == "receipt":
                owner = self.contracts.get(b["claim"])
                if owner is None:
                    raise GPError("E_REF", "unknown contract")
                if owner == member:
                    raise GPError("E_SOD_SELF_RECEIPT")
            self.chains[key] = (seq, pid)
            self.chain_ids.setdefault(key, {})[seq] = pid
        # append
        rec = {"log_index": idx, "packet": pid, "intake": annot}
        leaf = jcs(rec)
        self.head = sha256(PREFIX_LOG + self.head + sha256(leaf))
        self.log_size = idx + 1
        self.entries.append(leaf)
        self.packet_bytes[pid] = jcs(p)
        self.by_key.setdefault(key, []).append([idx, pid])
        self.ids.append(pid)
        return rec

    # ---- fork quarantine (section 4.9, Q8)
    def _fork(self, p, r, key, seq, other, idx, entry, annot):
        keys = [key]
        k = key
        while k in self.successor:          # a pending self-rotation does not escape
            k = self.successor[k]
            keys.append(k)
        rec = {"key": key, "seq": seq, "with": other}
        if self.mode == "replay" and entry.get("intake", {}).get("fork") != rec:
            raise GPError("E_INTAKE_RECORD")
        annot["fork"] = rec
        self.quarantine[key] = {"member_id": r["member_id"], "device_id": r["device_id"], "seq": seq,
                                "packets": sorted([other, p["id"]]), "keys": sorted(keys),
                                "from": idx, "cleared_at": None, "cleared_by": None}

    # ---- kinds
    def _new_binding(self, member_id, device_id, keystr, roles, frm):
        check_key(keystr)
        if keystr in self.registry:
            raise GPError("E_KEY_DUPLICATE")
        for k, x in self.registry.items():
            if x["device_id"] == device_id and (x["member_id"] != member_id or x["until"] is None):
                raise GPError("E_KEY_DUPLICATE", "device_id in use")
        self.registry[keystr] = {"member_id": member_id, "device_id": device_id, "roles": list(roles),
                                 "from": frm, "until": None, "reason": None, "compromised_from": None}

    def _keeper_quorum_ok(self):
        live = {r["member_id"] for k, r in self.registry.items()
                if "keeper" in r["roles"] and r["until"] is None and self.quarantined(k) is None}
        return len(live) >= self.cfg["keeper_quorum"]

    def _key(self, p, b, signer, idx):
        op = b["op"]
        if op == "enroll":
            if "keeper" in b["roles"]:
                raise GPError("E_SOD_KEEPER_QUORUM", "keeper grants need a grove:config intent")
            if b["effective_at"] < idx:
                raise GPError("E_SCHEMA", "effective_at in the past")
            self._new_binding(b["member_id"], b["device_id"], b["key"], b["roles"], b["effective_at"])
        elif op == "retire":
            t = self.registry.get(b["key"])
            if t is None or t["until"] is not None:
                raise GPError("E_REF", "no live binding for key")
            if self.quarantined(b["key"]) is not None:
                raise GPError("E_SOD_KEEPER_QUORUM", "quarantine clears only by keeper_quorum approval")
            eff = b["effective_at"]
            if b["reason"] == "retired":
                if eff < idx:
                    raise GPError("E_SCHEMA", "effective_at in the past")
                t["until"], t["reason"] = max(eff, t["from"]), "retired"
            else:
                if eff < t["from"] or eff > idx:
                    raise GPError("E_SCHEMA", "compromise window")
                t["until"], t["reason"], t["compromised_from"] = idx + 1, "key_compromise", eff
                for i, pid in self.by_key.get(b["key"], []):
                    if eff <= i < idx and pid not in self.tainted:
                        self.tainted.append(pid)
            if not self._keeper_quorum_ok():
                raise GPError("E_KEEPER_QUORUM")
        else:  # rotate
            t = self.registry.get(b["key"])
            if t is None or t["until"] is not None:
                raise GPError("E_REF", "no live binding for key")
            if self.quarantined(b["key"]) is not None:
                raise GPError("E_QUARANTINE_SURVIVES_ROTATE")
            if b["effective_at"] < idx:
                raise GPError("E_SCHEMA", "effective_at in the past")
            eff = b["effective_at"]
            t["until"], t["reason"] = eff, "rotated"
            check_key(b["new_key"])
            if b["new_key"] in self.registry:
                raise GPError("E_KEY_DUPLICATE")
            self.registry[b["new_key"]] = {"member_id": t["member_id"], "device_id": t["device_id"],
                                           "roles": list(t["roles"]), "from": eff, "until": None,
                                           "reason": None, "compromised_from": None}
            self.successor[b["key"]] = b["new_key"]

    def _intent(self, p, b, member, idx):
        hand, op, tg = b["hand"], b["op"], b["target"]
        if hand == "grove:vault":
            if op != "erase":
                raise GPError("E_SCHEMA", "vault op")
            _closed(tg, ("digests",), ("digests",))
            if not isinstance(tg["digests"], list) or not tg["digests"]:
                raise GPError("E_SCHEMA")
            for dg in tg["digests"]:
                e = self.erasable.get(dg)
                if e is None or e["status"] != "live":
                    raise GPError("E_ERASE_TARGET")
        elif hand == "grove:config":
            if op == "rotate_epoch":
                if "match_key" in tg:
                    raise GPError("E_KEY_MATERIAL_IN_LOG")
                _closed(tg, ("epoch", "pack", "commit"), ("epoch", "pack", "commit"))
                if not _is_id(tg["epoch"]) or tg["epoch"] in self.epochs or len(b64d(tg["commit"], "E_SCHEMA")) != 32:
                    raise GPError("E_SCHEMA", "epoch")
            elif op == "enroll_keeper":
                _closed(tg, ("member_id", "device_id", "key", "roles"), ("member_id", "device_id", "key", "roles"))
                _check_roles(tg["roles"])
                if "keeper" not in tg["roles"] or not _is_id(tg["member_id"]) or not _is_id(tg["device_id"]):
                    raise GPError("E_SCHEMA", "enroll_keeper")
                check_key(tg["key"])
                if tg["key"] in self.registry:
                    raise GPError("E_KEY_DUPLICATE")
            elif op == "clear_quarantine":
                _closed(tg, ("key",), ("key",))
                parse_key(tg["key"])
                q = self.quarantine.get(tg["key"])
                if q is None or q["cleared_at"] is not None:
                    raise GPError("E_REF", "no open quarantine for key")
            else:
                raise GPError("E_SCHEMA", "config op")
        elif hand.startswith("grove:"):
            raise GPError("E_SCHEMA", "hand")
        else:
            if self.cfg["ring"] >= 1 and len(self._members_with("approver", idx)) < 2:
                raise GPError("E_SOD_APPROVER_POOL")
        self.intents[p["id"]] = {"hand": hand, "op": op, "target": tg, "proposer": member,
                                 "approved_by": [], "status": "open", "executed_at": None}

    def _approval(self, p, b, member, idx, entry, annot):
        it = self.intents[b["intent"]]
        if it["status"] != "open":
            raise GPError("E_INTENT_CLOSED")
        if member == it["proposer"]:
            raise GPError("E_SOD_SELF_APPROVE")
        if member in it["approved_by"]:
            raise GPError("E_SOD_DUPLICATE_MEMBER")
        if b["outcome"] != "approve":
            return
        it["approved_by"] = sorted(it["approved_by"] + [member])
        need = self.cfg["keeper_quorum"] if it["hand"].startswith("grove:") else 1
        if len(it["approved_by"]) < need:
            return
        it["status"], it["executed_at"] = "approved", idx
        tgt = it["target"]
        if it["hand"] == "grove:vault":
            for dg in tgt["digests"]:
                e = self.erasable.get(dg)
                if e is None or e["status"] != "live":
                    raise GPError("E_ERASE_TARGET")
                e["status"], e["tag"], e["erased_at"] = "erased", None, idx
                if self.vault is not None:
                    if self._aead():
                        self.vault["data_keys"].pop(dg, None)  # crypto-shred: key gone, record stays
                    else:
                        self.vault["data"].pop(dg, None)
        elif it["op"] == "enroll_keeper":
            self._new_binding(tgt["member_id"], tgt["device_id"], tgt["key"], tgt["roles"], idx + 1)
        elif it["op"] == "clear_quarantine":
            q = self.quarantine.get(tgt["key"])
            if q is None or q["cleared_at"] is not None:
                raise GPError("E_REF", "no open quarantine for key")
            for k in q["keys"]:
                t = self.registry[k]
                if t["until"] is None or t["until"] > idx + 1:
                    t["until"] = max(idx + 1, t["from"])
                t["reason"] = "forked"  # permanent: no rotation or re-enrollment revives this key
            q["cleared_at"], q["cleared_by"] = idx, p["body"]["intent"]
            if not self._keeper_quorum_ok():
                raise GPError("E_KEEPER_QUORUM")
        elif it["op"] == "rotate_epoch":
            new, old = tgt["epoch"], self.epoch
            live = sorted(d for d, e in self.erasable.items() if e["status"] == "live")
            if self.mode == "intake":
                self._vault_check(new, tgt["commit"])
                nk = b64d(self.vault["match_keys"][new])
                retag = []
                for dg in live:
                    name, value = open_disclosure(self._vault_disclosure(dg))
                    retag.append({"digest": dg, "path": self.erasable[dg]["path"],
                                  "tag": match_tag(nk, self.erasable[dg]["path"], value)})
                del self.vault["match_keys"][old]  # old epoch key is destroyed
            else:
                retag = entry.get("intake", {}).get("retag", [])
                if sorted(x.get("digest") for x in retag) != live:
                    raise GPError("E_INTAKE_RECORD")
            if retag:
                annot["retag"] = retag
            for x in retag:
                self.erasable[x["digest"]]["tag"] = x["tag"]
                self.erasable[x["digest"]]["epoch"] = new
            self.epochs[old]["until"] = idx + 1
            self.epochs[new] = {"commit": tgt["commit"], "from": idx + 1, "until": None}
            self.epoch = new

    def _erasable_field(self, p, b, discs, idx, entry, annot):
        if "value" in b:
            raise GPError("E_ERASABLE_INLINE")
        path = "/body/value"
        if self.mode == "intake":
            hit = [(dg, v) for dg, v in discs.items() if v[0] == "value" and dg in b.get("_sd", [])]
            if len(hit) != 1:
                raise GPError("E_DISCLOSURE", "erasable value disclosure missing")
            dg, (name, value, disc) = hit[0]
            tag = match_tag(b64d(self.vault["match_keys"][self.epoch]), path, value)
            if self._aead():
                if dg in self.vault["records"]:
                    raise GPError("E_DISCLOSURE", "digest reused")
                dk, nonce = drbg_take(self.vault, 32), drbg_take(self.vault, 12)
                rec = vault_seal_record(dk, nonce, self.grove, self.epoch, p["id"], path, disc)
                vault_check_unique(self.vault["records"], self.vault["data_keys"], rec, dk)
                self.vault["records"][dg] = rec
                self.vault["data_keys"][dg] = b64e(dk)
            else:
                self.vault["data"][dg] = disc
            tags = [{"digest": dg, "path": path, "tag": tag}]
        else:
            tags = entry.get("intake", {}).get("tags", [])
            if len(tags) != 1 or tags[0].get("digest") not in b.get("_sd", []) or tags[0].get("path") != path:
                raise GPError("E_INTAKE_RECORD")
            dg, tag = tags[0]["digest"], tags[0]["tag"]
        if dg in self.erasable:
            raise GPError("E_DISCLOSURE", "digest reused")
        annot["tags"] = tags
        self.erasable[dg] = {"packet": p["id"], "path": path, "epoch": self.epoch, "tag": tag,
                             "status": "live", "erased_at": None}


def verify_fork_proof(proof):
    """A fork proof is self-certifying: two packets, both validly signed by one
    key at one chain seq, with different ids. Anyone can check it offline (G1)."""
    _closed(proof, ("key", "seq", "packets"), ("key", "seq", "packets"))
    pk = proof["packets"]
    if not isinstance(pk, list) or len(pk) != 2:
        raise GPError("E_SCHEMA", "fork proof needs 2 packets")
    ids = []
    for x in pk:
        x = validate_value(x)
        check_schema(x)
        verify_packet_crypto(x)
        if x["issuer"]["key"] != proof["key"] or x["chain"]["seq"] != proof["seq"]:
            raise GPError("E_REF", "packet does not match the claimed key and seq")
        ids.append(x["id"])
    if ids[0] == ids[1]:
        raise GPError("E_REF", "same id is a resend, not a fork")
    if x["audience"] != validate_value(pk[0])["audience"]:
        raise GPError("E_AUDIENCE", "fork packets address different groves")
    return sorted(ids)


# --------------------------------------------------------------------------
# AES-256 (FIPS 197) and GCM (NIST SP 800-38D), pure Python
# --------------------------------------------------------------------------
def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a


def _aes_tables():
    exp, log = [0] * 255, [0] * 256
    x = 1
    for i in range(255):
        exp[i], log[x] = x, i
        x ^= _xtime(x)  # multiply by the generator 3
    sbox = [0] * 256
    for a in range(256):
        b = 0 if a == 0 else exp[(255 - log[a]) % 255]
        s = b
        for _ in range(4):
            b = ((b << 1) | (b >> 7)) & 0xFF
            s ^= b
        sbox[a] = s ^ 0x63
    return sbox


SBOX = _aes_tables()
assert SBOX[0x00] == 0x63 and SBOX[0x01] == 0x7C and SBOX[0x53] == 0xED


def aes256_expand(key):
    if len(key) != 32:
        raise GPError("E_VAULT_KEY")
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(15)]


def aes_encrypt_block(rk, block):
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for rnd in range(1, 15):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows (column-major)
        if rnd != 14:
            m = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                m += [a[r] ^ t ^ _xtime(a[r] ^ a[(r + 1) % 4]) for r in range(4)]
            s = m
        s = [s[i] ^ rk[rnd][i] for i in range(16)]
    return bytes(s)


_R = 0xE1 << 120


def _gf128_mul(x, y):
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


def _ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        y = _gf128_mul(y ^ int.from_bytes(data[i:i + 16], "big"), h)
    return y


def _pad16(b):
    return b + bytes(-len(b) % 16)


def _gctr(rk, icb, data):
    out = bytearray()
    cb = int.from_bytes(icb, "big")
    for i in range(0, len(data), 16):
        ks = aes_encrypt_block(rk, cb.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        cb = (cb & ~0xFFFFFFFF) | ((cb + 1) & 0xFFFFFFFF)  # inc32
    return bytes(out)


def _gcm_j0(rk, h, iv):
    if len(iv) == 12:
        return iv + b"\x00\x00\x00\x01"
    return _ghash(h, _pad16(iv) + bytes(8) + (8 * len(iv)).to_bytes(8, "big")).to_bytes(16, "big")


def gcm_encrypt(key, iv, aad, pt):
    """Full SP 800-38D GCM (any IV length, 128-bit tag). Returns (ct, tag)."""
    rk = aes256_expand(key)
    h = int.from_bytes(aes_encrypt_block(rk, bytes(16)), "big")
    j0 = _gcm_j0(rk, h, iv)
    inc = int.from_bytes(j0, "big")
    icb = ((inc & ~0xFFFFFFFF) | ((inc + 1) & 0xFFFFFFFF)).to_bytes(16, "big")
    ct = _gctr(rk, icb, pt)
    s = _ghash(h, _pad16(aad) + _pad16(ct) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ct)).to_bytes(8, "big"))
    tag = _gctr(rk, j0, s.to_bytes(16, "big"))
    return ct, tag


def gcm_decrypt(key, iv, aad, ct, tag):
    rk = aes256_expand(key)
    h = int.from_bytes(aes_encrypt_block(rk, bytes(16)), "big")
    j0 = _gcm_j0(rk, h, iv)
    s = _ghash(h, _pad16(aad) + _pad16(ct) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ct)).to_bytes(8, "big"))
    if not hmac.compare_digest(_gctr(rk, j0, s.to_bytes(16, "big")), tag):
        raise GPError("E_VAULT_AUTH")
    inc = int.from_bytes(j0, "big")
    icb = ((inc & ~0xFFFFFFFF) | ((inc + 1) & 0xFFFFFFFF)).to_bytes(16, "big")
    return _gctr(rk, icb, ct)


# RFC 5116 AEAD_AES_256_GCM: K_LEN 32, N_MIN = N_MAX = 12, tag 16, output C || T.
def aead_seal(key, nonce, aad, pt):
    if len(key) != 32:
        raise GPError("E_VAULT_KEY")
    if len(nonce) != 12:
        raise GPError("E_VAULT_NONCE")
    ct, tag = gcm_encrypt(key, nonce, aad, pt)
    return ct + tag


def aead_open(key, nonce, aad, sealed):
    if len(key) != 32:
        raise GPError("E_VAULT_KEY")
    if len(nonce) != 12:
        raise GPError("E_VAULT_NONCE")
    if len(sealed) < 16:
        raise GPError("E_VAULT_TAG")
    return gcm_decrypt(key, nonce, aad, sealed[:-16], sealed[-16:])


# --------------------------------------------------------------------------
# Vault records (gp-vault-v1)
# --------------------------------------------------------------------------
VAULT_FIELDS = ("v", "alg", "digest", "grove", "epoch", "packet", "pointer", "nonce", "ct", "tag")


def vault_aad(grove, epoch, packet, pointer, digest):
    return PREFIX_VAULT + jcs({"digest": digest, "epoch": epoch, "grove": grove,
                               "packet": packet, "pointer": pointer})


def vault_seal_record(key, nonce, grove, epoch, packet, pointer, disclosure):
    dg = disclosure_digest(disclosure)
    check_pointer(pointer)
    sealed = aead_seal(key, nonce, vault_aad(grove, epoch, packet, pointer, dg), disclosure.encode("ascii"))
    return {"v": "gp-vault-v1", "alg": "AEAD_AES_256_GCM", "digest": dg, "grove": grove, "epoch": epoch,
            "packet": packet, "pointer": pointer, "nonce": b64e(nonce), "ct": b64e(sealed[:-16]),
            "tag": b64e(sealed[-16:])}


def vault_open_record(rec, key):
    """Decrypt one vault record. key: base64url string, raw bytes, or None
    (destroyed). Check order: shredded, record shape, key, nonce, tag,
    authentication, then the plaintext must be the committed disclosure."""
    if key is None:
        raise GPError("E_VAULT_SHREDDED")
    _closed(rec, VAULT_FIELDS, VAULT_FIELDS, "E_VAULT_RECORD")
    if rec["v"] != "gp-vault-v1" or rec["alg"] != "AEAD_AES_256_GCM":
        raise GPError("E_VAULT_RECORD")
    for f in ("digest", "grove", "epoch", "packet", "pointer"):
        if not isinstance(rec[f], str):
            raise GPError("E_VAULT_RECORD")
    k = b64d(key, "E_VAULT_KEY") if isinstance(key, str) else bytes(key)
    if len(k) != 32:
        raise GPError("E_VAULT_KEY")
    nonce = b64d(rec["nonce"], "E_VAULT_RECORD")
    if len(nonce) != 12:
        raise GPError("E_VAULT_NONCE")
    tag = b64d(rec["tag"], "E_VAULT_RECORD")
    if len(tag) != 16:
        raise GPError("E_VAULT_TAG")
    ct = b64d(rec["ct"], "E_VAULT_RECORD")
    pt = gcm_decrypt(k, nonce, vault_aad(rec["grove"], rec["epoch"], rec["packet"], rec["pointer"],
                                         rec["digest"]), ct, tag)
    try:
        disc = pt.decode("ascii")
        open_disclosure(disc)
    except (UnicodeDecodeError, GPError):
        raise GPError("E_VAULT_DIGEST")
    if disclosure_digest(disc) != rec["digest"]:
        raise GPError("E_VAULT_DIGEST")
    return disc


def vault_check_unique(records, data_keys, new_rec, new_key):
    """96-bit nonces never repeat in one Vault, and data keys are never reused."""
    if any(r["nonce"] == new_rec["nonce"] for r in records.values()):
        raise GPError("E_VAULT_NONCE_REUSE")
    if b64e(new_key) in data_keys.values():
        raise GPError("E_VAULT_KEY_REUSE")


# --------------------------------------------------------------------------
# Exact decimals (gp-pred-v1): scaled integers, 18 fractional digits
# --------------------------------------------------------------------------
_DEC = re.compile(r"-?[0-9]+(\.[0-9]{1,18})?")
DEC_SCALE = 10 ** 18


def dec_parse(v):
    """Decimal string or JSON integer -> scaled int; None if not a decimal."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v * DEC_SCALE
    if not isinstance(v, str) or not _DEC.fullmatch(v):
        return None
    neg = v.startswith("-")
    body = v[1:] if neg else v
    ip, _, fp = body.partition(".")
    n = int(ip) * DEC_SCALE + int((fp + "0" * 18)[:18])
    return -n if neg else n


def dec_str(n):
    neg = n < 0
    n = -n if neg else n
    ip, fp = divmod(n, DEC_SCALE)
    s = str(ip)
    fs = ("%018d" % fp).rstrip("0")
    if fs:
        s += "." + fs
    return "-" + s if neg and n else s


# --------------------------------------------------------------------------
# gp-pred-v1: closed detector catalog (section 10.2)
# --------------------------------------------------------------------------
def _jkey(v):
    return jcs(v)


DETECTORS = {
    # name: (required params, optional params)
    "value_mismatch": (("entity", "field", "sources"), ("where",)),
    "ledger_gap": (("entity", "field"), ("partition", "where")),
    "status_conflict": (("entity", "field", "source_a", "source_b", "conflicts"), ()),
    "duplicate_serial": (("entity", "field"), ("where",)),
    "data_quality": (("entity", "field", "rule"), ("arg",)),
    "missing_record": (("entity", "field"), ("where",)),
    "aggregate_variance": (("entity", "field", "source_a", "tolerance"), ("group_by", "source_b", "expected")),
    "temporal_order": (("entity", "before", "after"), ()),
    "claim_check": (("claim", "expect"), ()),
    "field_authority_drift": (("entity", "field"), ("where",)),
}
ERASABLE_OK = ("value_mismatch", "duplicate_serial", "missing_record", "status_conflict", "field_authority_drift")
DQ_TYPES = ("array", "boolean", "decimal", "integer", "null", "object", "string")
DQ_FORMATS = ("ascii-printable", "base64url", "gp-time-v1", "nfc")


def _pstr(v):
    if not isinstance(v, str) or not 0 < len(v) <= 64:
        raise GPError("E_PRED", "string parameter")
    return v


def _pdec(v):
    if not isinstance(v, str) or dec_parse(v) is None:
        raise GPError("E_PRED", "decimal parameter must be a decimal string")
    return dec_parse(v)


def _pint(v):
    if not _is_int(v):
        raise GPError("E_PRED", "integer parameter")
    return v


def check_predicate(pred, pack):
    """Validate a gp-pred-v1 predicate against a pack. Returns the predicate."""
    if not isinstance(pred, dict):
        raise GPError("E_PRED", "predicate must be an object (Draft 0.1 expr strings are gone)")
    for k in pred:
        if k not in ("lang", "detector", "params", "max_findings"):
            raise GPError("E_PRED", "unknown predicate member " + k)
    if pred.get("lang") != "gp-pred-v1":
        raise GPError("E_PRED", "lang")
    det = pred.get("detector")
    if det not in DETECTORS:
        raise GPError("E_PRED", "unknown detector")
    mf = pred.get("max_findings", 0)
    if not _is_int(mf) or mf < 0:
        raise GPError("E_PRED", "max_findings")
    pa = pred.get("params")
    if not isinstance(pa, dict):
        raise GPError("E_PRED", "params")
    req, opt = DETECTORS[det]
    for k in pa:
        if k not in req and k not in opt:
            raise GPError("E_PRED", "undeclared parameter " + k)
    for k in req:
        if k not in pa:
            raise GPError("E_PRED", "missing parameter " + k)
    if det == "claim_check":
        if not isinstance(pa["claim"], str) or not re.fullmatch(r"gp1:sha256:[0-9a-f]{64}", pa["claim"]):
            raise GPError("E_PRED", "claim id")
        if pa["expect"] not in ("holding", "untested", "falsified"):
            raise GPError("E_PRED", "expect")
        return pred
    ent = _pstr(pa["entity"])
    if ent not in pack["entities"]:
        raise GPError("E_PRED", "entity not declared by the pack")
    erasable = set(pack.get("erasable", []))
    fields = [_pstr(pa[k]) for k in ("field", "partition", "group_by", "before", "after") if k in pa]
    where = pa.get("where", {})
    if not isinstance(where, dict):
        raise GPError("E_PRED", "where must be an object of exact-equality tests")
    for k in where:
        _pstr(k)
        if ent + "." + k in erasable:
            raise GPError("E_PRED", "where cannot test an erasable field")
    for f in fields:
        if ent + "." + f in erasable and (det not in ERASABLE_OK or f != pa.get("field")):
            raise GPError("E_PRED", "detector not allowed on an erasable field")
    if det == "value_mismatch":
        s = pa["sources"]
        if not isinstance(s, list) or len(s) != 2 or s[0] == s[1]:
            raise GPError("E_PRED", "sources must be 2 distinct sources")
        for x in s:
            _pstr(x)
    elif det == "status_conflict":
        _pstr(pa["source_a"])
        _pstr(pa["source_b"])
        c = pa["conflicts"]
        if not isinstance(c, list) or not c or any(not isinstance(x, list) or len(x) != 2 for x in c):
            raise GPError("E_PRED", "conflicts must be [[a, b], ...]")
    elif det == "data_quality":
        rule, has_arg = pa["rule"], "arg" in pa
        if rule == "required":
            if has_arg:
                raise GPError("E_PRED", "required takes no arg")
        elif not has_arg:
            raise GPError("E_PRED", "missing arg")
        else:
            a = pa["arg"]
            if rule == "type":
                if a not in DQ_TYPES:
                    raise GPError("E_PRED", "type")
            elif rule == "enum":
                if not isinstance(a, list) or not a:
                    raise GPError("E_PRED", "enum")
            elif rule == "format":
                if a not in DQ_FORMATS:
                    raise GPError("E_PRED", "format")
            elif rule in ("length_range", "int_range", "decimal_range"):
                if not isinstance(a, dict) or sorted(a) != ["max", "min"]:
                    raise GPError("E_PRED", "range needs exactly min and max")
                conv = _pdec if rule == "decimal_range" else _pint
                lo, hi = conv(a["min"]), conv(a["max"])
                if lo > hi or (rule == "length_range" and lo < 0):
                    raise GPError("E_PRED", "range")
            else:
                raise GPError("E_PRED", "unknown rule")
    elif det == "aggregate_variance":
        _pstr(pa["source_a"])
        if ("source_b" in pa) == ("expected" in pa):
            raise GPError("E_PRED", "exactly one of source_b or expected")
        if "source_b" in pa:
            _pstr(pa["source_b"])
        else:
            _pdec(pa["expected"])
        if _pdec(pa["tolerance"]) < 0:
            raise GPError("E_PRED", "tolerance")
    return pred


def check_tables(tables):
    """Shape of a gp-pred-v1 table set (E_SCHEMA on any deviation)."""
    _closed(tables, ("pack", "observations", "claims"), ("pack", "observations"))
    pack = tables["pack"]
    _closed(pack, ("entities", "authority", "erasable"), ("entities",))
    if not isinstance(pack["entities"], dict) or not pack["entities"]:
        raise GPError("E_SCHEMA", "entities")
    for e, d in pack["entities"].items():
        _closed(d, ("closed_world", "keys"), ("closed_world",))
        if not isinstance(d["closed_world"], bool):
            raise GPError("E_SCHEMA", "closed_world")
        if not isinstance(d.get("keys", []), list) or any(not isinstance(k, str) for k in d.get("keys", [])):
            raise GPError("E_SCHEMA", "keys")
    auth = pack.get("authority", {})
    if not isinstance(auth, dict):
        raise GPError("E_SCHEMA", "authority")
    for f, rank in auth.items():
        if (not isinstance(rank, list) or not rank or any(not isinstance(x, str) for x in rank)
                or len(set(rank)) != len(rank)):
            raise GPError("E_SCHEMA", "authority ranking")
    er = pack.get("erasable", [])
    if not isinstance(er, list) or any(not isinstance(x, str) for x in er):
        raise GPError("E_SCHEMA", "erasable")
    if not isinstance(tables["observations"], list):
        raise GPError("E_SCHEMA", "observations")
    for o in tables["observations"]:
        _closed(o, ("entity", "key", "field", "source", "log_index", "value", "tag"),
                ("entity", "key", "field", "source", "log_index"))
        for k in ("entity", "key", "field", "source"):
            if not isinstance(o[k], str):
                raise GPError("E_SCHEMA", "observation")
        if o["entity"] not in pack["entities"] or not _is_int(o["log_index"]) or o["log_index"] < 0:
            raise GPError("E_SCHEMA", "observation")
        is_er = (o["entity"] + "." + o["field"]) in er
        if ("tag" in o) == ("value" in o) or ("tag" in o) != is_er:
            raise GPError("E_SCHEMA", "erasable fields carry only tags; others only values")
        if "tag" in o and (not isinstance(o["tag"], str) or len(b64d(o["tag"], "E_SCHEMA")) != 32):
            raise GPError("E_SCHEMA", "tag")
    cl = tables.get("claims", {})
    if not isinstance(cl, dict) or any(v not in ("holding", "untested", "falsified") for v in cl.values()):
        raise GPError("E_SCHEMA", "claims")
    return tables


class PredTables:
    """Reconciler view for gp-pred-v1 (sections 7.2, 8.2, 10.2).

    observations: [{entity, key, field, source, log_index, value | tag}]
    Erasable values appear only as {"tag": t}, so detectors compare tags."""

    def __init__(self, tables):
        self.pack = tables["pack"]
        self.claims = tables.get("claims", {})
        self.latest = {}   # (entity, key, field, source) -> (log_index, value)
        self.keys = {}
        for o in tables.get("observations", []):
            v = {"tag": o["tag"]} if "tag" in o else o["value"]
            k = (o["entity"], o["key"], o["field"], o["source"])
            if k not in self.latest or self.latest[k][0] < o["log_index"]:
                self.latest[k] = (o["log_index"], v)
            self.keys.setdefault(o["entity"], set()).add(o["key"])
        for e, d in self.pack["entities"].items():
            self.keys.setdefault(e, set()).update(d.get("keys", []))

    def universe(self, ent):
        return sorted(self.keys.get(ent, set()), key=_jkey)

    def closed(self, ent):
        return self.pack["entities"][ent].get("closed_world", False) is True

    def source_value(self, ent, key, field, source):
        x = self.latest.get((ent, key, field, source))
        return None if x is None else x[1]

    def ranking(self, ent, field):
        return self.pack.get("authority", {}).get(ent + "." + field)

    def current(self, ent, key, field):
        """(value, source) of the authoritative value, or None."""
        rank = self.ranking(ent, field)
        if rank is not None:
            for s in rank:
                x = self.latest.get((ent, key, field, s))
                if x is not None:
                    return x[1], s
            return None
        best = None
        for (e, k, f, s), (i, v) in self.latest.items():
            if e == ent and k == key and f == field and (best is None or i > best[0]):
                best = (i, v, s)
        return None if best is None else (best[1], best[2])

    def matches(self, ent, key, where):
        for f, want in where.items():
            c = self.current(ent, key, f)
            if c is None or jcs(c[0]) != jcs(want):
                return False
        return True


def _sorted_findings(fs):
    return sorted(fs, key=_jkey)


def eval_predicate(pred, tables):
    """Evaluate a predicate. Returns {count, findings, passed, assurance}."""
    t = PredTables(check_tables(validate_value(tables)))
    check_predicate(pred, t.pack)
    det, pa = pred["detector"], pred["params"]
    mf = pred.get("max_findings", 0)
    findings, count = [], None
    world = "closed"
    if det == "claim_check":
        if pa["claim"] not in t.claims:
            raise GPError("E_PRED", "claim_check names an unknown contract")
        st = t.claims[pa["claim"]]
        if st != pa["expect"]:
            findings.append({"claim": pa["claim"], "status": st})
    else:
        ent = pa["entity"]
        world = "closed" if t.closed(ent) else "open"
        where = pa.get("where", {})
        keys = [k for k in t.universe(ent) if t.matches(ent, k, where)]
        f = pa.get("field")
        if det == "value_mismatch":
            for k in keys:
                a = t.source_value(ent, k, f, pa["sources"][0])
                b = t.source_value(ent, k, f, pa["sources"][1])
                if a is not None and b is not None and jcs(a) != jcs(b):
                    findings.append({"key": k, "a": a, "b": b})
        elif det == "status_conflict":
            bad = {jcs(x) for x in pa["conflicts"]}
            for k in keys:
                a = t.source_value(ent, k, f, pa["source_a"])
                b = t.source_value(ent, k, f, pa["source_b"])
                if a is not None and b is not None and jcs([a, b]) in bad:
                    findings.append({"key": k, "a": a, "b": b})
        elif det == "duplicate_serial":
            groups = {}
            for k in keys:
                c = t.current(ent, k, f)
                if c is not None:
                    groups.setdefault(jcs(c[0]), (c[0], []))[1].append(k)
            for _, (v, ks) in groups.items():
                if len(ks) > 1:
                    findings.append({"value": v, "keys": sorted(ks, key=_jkey)})
        elif det == "missing_record":
            if world != "closed":
                raise GPError("E_PRED", "missing_record needs a closed-world entity set")
            for k in keys:
                if t.current(ent, k, f) is None:
                    findings.append({"key": k})
        elif det == "field_authority_drift":
            rank = t.ranking(ent, f)
            if rank is None:
                raise GPError("E_PRED", "field_authority_drift needs a ranked field")
            for k in keys:
                c = t.current(ent, k, f)
                if c is None:
                    continue
                dissent = sorted(s for s in rank if t.source_value(ent, k, f, s) is not None
                                 and jcs(t.source_value(ent, k, f, s)) != jcs(c[0]))
                if c[1] != rank[0] or dissent:
                    findings.append({"key": k, "source": c[1], "dissent": dissent})
        elif det == "ledger_gap":
            parts = {}
            for k in keys:
                c = t.current(ent, k, f)
                if c is None or not _is_int(c[0]):
                    continue
                pv = None
                if "partition" in pa:
                    pc = t.current(ent, k, pa["partition"])
                    if pc is None:
                        continue
                    pv = pc[0]
                parts.setdefault(jcs(pv), (pv, set()))[1].add(c[0])
            count = 0
            for _, (pv, vals) in parts.items():
                s = sorted(vals)
                for a, b in zip(s, s[1:]):
                    if b - a > 1:
                        findings.append({"partition": pv, "from": a + 1, "to": b - 1})
                        count += b - a - 1
        elif det == "data_quality":
            rule, arg = pa["rule"], pa.get("arg")
            for k in keys:
                c = t.current(ent, k, f)
                v = None if c is None else c[0]
                if c is None:
                    if rule == "required":
                        findings.append({"key": k, "value": None})
                    continue
                if not _dq_ok(rule, arg, v):
                    findings.append({"key": k, "value": v})
        elif det == "aggregate_variance":
            tol = dec_parse(pa["tolerance"])
            groups = {}
            for k in keys:
                gv = None
                if "group_by" in pa:
                    gc = t.current(ent, k, pa["group_by"])
                    if gc is None:
                        continue
                    gv = gc[0]
                g_ = groups.setdefault(jcs(gv), [gv, 0, 0])
                a = dec_parse(t.source_value(ent, k, f, pa["source_a"]))
                g_[1] += a or 0
                if "source_b" in pa:
                    b = dec_parse(t.source_value(ent, k, f, pa["source_b"]))
                    g_[2] += b or 0
            for _, (gv, sa, sb) in groups.items():
                if "expected" in pa:
                    sb = dec_parse(pa["expected"])
                if abs(sa - sb) > tol:
                    findings.append({"group": gv, "a": dec_str(sa), "b": dec_str(sb), "diff": dec_str(abs(sa - sb))})
        elif det == "temporal_order":
            for k in keys:
                b, a = t.current(ent, k, pa["before"]), t.current(ent, k, pa["after"])
                if b is None or a is None or not _is_time(b[0]) or not _is_time(a[0]):
                    continue
                if a[0] < b[0]:
                    findings.append({"key": k, "before": b[0], "after": a[0]})
    findings = _sorted_findings(findings)
    if count is None:
        count = len(findings)
    if count > 0:
        assurance = "detected"
    else:
        assurance = "absent" if world == "closed" else "not_detected"
    return {"count": count, "findings": findings, "passed": count <= mf, "assurance": assurance}


def _is_time(v):
    try:
        check_time(v)
        return True
    except GPError:
        return False


def _dq_ok(rule, arg, v):
    if rule == "required":
        return True
    if rule == "type":
        return {"string": isinstance(v, str), "integer": _is_int(v),
                "decimal": isinstance(v, str) and dec_parse(v) is not None,
                "boolean": isinstance(v, bool), "null": v is None, "object": isinstance(v, dict),
                "array": isinstance(v, list)}[arg]
    if rule == "enum":
        return jcs(v) in {jcs(x) for x in arg}
    if rule == "length_range":
        return isinstance(v, str) and arg["min"] <= len(v) <= arg["max"]
    if rule == "int_range":
        return _is_int(v) and arg["min"] <= v <= arg["max"]
    if rule == "decimal_range":
        d = dec_parse(v) if not isinstance(v, bool) else None
        return d is not None and dec_parse(arg["min"]) <= d <= dec_parse(arg["max"])
    if rule == "format":
        if not isinstance(v, str):
            return False
        if arg == "gp-time-v1":
            return _is_time(v)
        if arg == "base64url":
            try:
                b64d(v)
                return True
            except GPError:
                return False
        if arg == "nfc":
            return unicodedata.is_normalized("NFC", v)
        return all(0x20 <= ord(ch) <= 0x7E for ch in v)
    return False


def claim_status(contract_pred, tables, receipts):
    """Evidence-tier claim status (sections 7.3, 10.1).

    receipts: chronological [{verdict, probe: null | {world, findings}}].
    T1: a survived_validation backed by an open-world probe that found
        nothing is 'not_detected'; it cannot prove absence, so it never
        moves a claim (treated like inconclusive: status kept, flagged).
    T2: if current Field evidence makes the contract's own predicate fail
        (count > max_findings), the claim is 'falsified' whatever the
        receipts say. No receipt, flag or max_findings can suppress it."""
    ev = eval_predicate(contract_pred, tables)
    max_f = contract_pred.get("max_findings", 0)
    status, flagged, ever_false = "untested", False, False
    if not isinstance(receipts, list):
        raise GPError("E_SCHEMA", "receipts")
    for r in receipts:
        _closed(r, ("verdict", "probe"), ("verdict",))
        if r["verdict"] not in ("falsified_in_validation", "survived_validation", "inconclusive"):
            raise GPError("E_SCHEMA", "verdict")
        if r.get("probe") is not None:
            _closed(r["probe"], ("world", "findings"), ("world", "findings"))
            if r["probe"]["world"] not in ("closed", "open") or not _is_int(r["probe"]["findings"]) or r["probe"]["findings"] < 0:
                raise GPError("E_SCHEMA", "probe")
        v, pr = r["verdict"], r.get("probe")
        if v == "falsified_in_validation":
            status, flagged, ever_false = "falsified", False, True
        elif v == "survived_validation":
            if pr is None:
                if ever_false:  # a survival after a falsification must cite a later probe
                    flagged = True
                    continue
                status, flagged = "holding", False
            elif pr["findings"] > max_f:
                flagged = True  # probe findings exceeded max_findings; cannot establish holding
            elif pr["world"] == "open" and pr["findings"] == 0:
                flagged = True  # not_detected: cannot prove absence
            else:
                status, flagged = "holding", False
        else:  # inconclusive
            flagged = True
    contradiction = not ev["passed"]
    if contradiction:
        status = "falsified"
    return {"status": status, "flagged": flagged, "field_contradiction": contradiction,
            "assurance": ev["assurance"]}


# --------------------------------------------------------------------------
# RFC 9162 Merkle tree (section 2.1) and Ring 2 checkpoints
# --------------------------------------------------------------------------
def leaf_hash(data):
    return sha256(b"\x00" + data)


def node_hash(left, right):
    return sha256(b"\x01" + left + right)


def _k(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves):
    n = len(leaves)
    if n == 0:
        return sha256(b"")
    if n == 1:
        return leaf_hash(leaves[0])
    k = _k(n)
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))


def inclusion_path(m, leaves):
    n = len(leaves)
    if not 0 <= m < n:
        raise GPError("E_MERKLE_INDEX")
    if n == 1:
        return []
    k = _k(n)
    if m < k:
        return inclusion_path(m, leaves[:k]) + [mth(leaves[k:])]
    return inclusion_path(m - k, leaves[k:]) + [mth(leaves[:k])]


def _subproof(m, leaves, b):
    n = len(leaves)
    if m == n:
        return [] if b else [mth(leaves)]
    k = _k(n)
    if m <= k:
        return _subproof(m, leaves[:k], b) + [mth(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [mth(leaves[:k])]


def consistency_path(m, leaves):
    n = len(leaves)
    if not 0 <= m <= n:
        raise GPError("E_MERKLE_INDEX")
    if m == 0 or m == n:
        return []
    return _subproof(m, leaves, True)


def _hashes(hexes):
    if not isinstance(hexes, list):
        raise GPError("E_MERKLE_ENCODING")
    out = []
    for h in hexes:
        if not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h):
            raise GPError("E_MERKLE_ENCODING")
        out.append(bytes.fromhex(h))
    return out


def _hash1(h):
    return _hashes([h])[0]


def verify_inclusion(leaf_hex, index, size, proof, root):
    """RFC 9162 section 2.1.3.2. leaf_hex is the leaf DATA (hex)."""
    if not isinstance(leaf_hex, str) or not re.fullmatch(r"(?:[0-9a-f]{2})*", leaf_hex):
        raise GPError("E_MERKLE_ENCODING")
    path, root = _hashes(proof), _hash1(root)
    if not _is_int(index) or not _is_int(size) or index < 0 or index >= size:
        raise GPError("E_MERKLE_INDEX")
    fn, sn, r = index, size - 1, leaf_hash(bytes.fromhex(leaf_hex))
    for p in path:
        if sn == 0:
            raise GPError("E_MERKLE_PROOF", "proof too long")
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0 or r != root:
        raise GPError("E_MERKLE_PROOF")


def verify_consistency(m, n, root_m, root_n, proof):
    """RFC 9162 section 2.1.4.2, with m == n and m == 0 pinned explicitly."""
    path, rm, rn = _hashes(proof), _hash1(root_m), _hash1(root_n)
    if not _is_int(m) or not _is_int(n) or m < 0 or m > n:
        raise GPError("E_MERKLE_INDEX")
    if m == n:
        if path or rm != rn:
            raise GPError("E_MERKLE_PROOF")
        return
    if m == 0:
        if path or rm != sha256(b""):
            raise GPError("E_MERKLE_PROOF")
        return
    if not path:
        raise GPError("E_MERKLE_PROOF")
    if m & (m - 1) == 0:
        path = [rm] + path
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            raise GPError("E_MERKLE_PROOF", "proof too long")
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    if sn != 0 or fr != rm or sr != rn:
        raise GPError("E_MERKLE_PROOF")


CP_FIELDS = ("v", "grove", "ring", "log_size", "head", "root", "state_hash", "time")


def checkpoint_msg(cp):
    return PREFIX_CHECKPOINT + sha256(jcs(cp))


def sign_checkpoint(cp, seeds):
    m = checkpoint_msg(cp)
    return {"checkpoint": cp, "sigs": [{"key": key_str(ed_public(s)), "value": b64e(ed_sign(s, m))}
                                       for s in seeds]}


def checkpoint_signers(env, grove):
    """Check shape and Keeper co-signatures of a Ring 2 checkpoint envelope.

    Every signer must be a Keeper device key that is enrolled, active and not
    quarantined at index log_size in this Grove's registry; signatures from at
    least keeper_quorum distinct Keeper member_ids are required (K1)."""
    env = validate_value(env)
    _closed(env, ("checkpoint", "sigs"), ("checkpoint", "sigs"))
    cp = env["checkpoint"]
    _closed(cp, CP_FIELDS, CP_FIELDS)
    if cp["v"] != "gp-checkpoint-v1" or not _is_int(cp["log_size"]) or cp["log_size"] < 0:
        raise GPError("E_SCHEMA", "checkpoint")
    for f in ("head", "root", "state_hash"):
        if not isinstance(cp[f], str) or not re.fullmatch(r"[0-9a-f]{64}", cp[f]):
            raise GPError("E_SCHEMA", "checkpoint hash")
    check_time(cp["time"])
    if cp["grove"] != grove.grove or cp["ring"] != grove.cfg["ring"]:
        raise GPError("E_AUDIENCE")
    if cp["ring"] < 2:
        raise GPError("E_AUDIENCE", "Merkle checkpoints are Ring 2 and above")
    m = checkpoint_msg(cp)
    seen, members = set(), set()
    if not isinstance(env["sigs"], list):
        raise GPError("E_SCHEMA")
    for s in env["sigs"]:
        _closed(s, ("key", "value"), ("key", "value"))
        r = grove._active(s["key"], cp["log_size"]) if isinstance(s["key"], str) else None
        if (s["key"] in seen or r is None or "keeper" not in r["roles"]
                or grove.quarantined(s["key"]) is not None):
            raise GPError("E_CHECKPOINT_SIG", "signer is not an active keeper device")
        seen.add(s["key"])
        try:
            ed_verify(parse_key(s["key"]), m, b64d(s["value"], "E_SIG_ENCODING"))
        except GPError:
            raise GPError("E_CHECKPOINT_SIG")
        members.add(r["member_id"])
    if len(members) < grove.cfg["keeper_quorum"]:
        raise GPError("E_CHECKPOINT_QUORUM")
    return cp


def verify_checkpoint(env, grove):
    """Signatures first, then the signed values must equal this replay."""
    cp = checkpoint_signers(env, grove)
    if cp["log_size"] != grove.log_size:
        raise GPError("E_CHECKPOINT_MISMATCH", "replay to log_size first")
    if (cp["head"] != grove.head.hex() or cp["root"] != grove.merkle_root().hex()
            or cp["state_hash"] != grove.state_hash()):
        raise GPError("E_CHECKPOINT_MISMATCH")
    return cp


def checkpoint_equivocation(env_a, env_b, grove):
    """Two validly co-signed checkpoints of one size with different roots or
    heads are a signed split view. Returns True when they equivocate."""
    a, b = checkpoint_signers(env_a, grove), checkpoint_signers(env_b, grove)
    return a["log_size"] == b["log_size"] and (a["root"] != b["root"] or a["head"] != b["head"])
