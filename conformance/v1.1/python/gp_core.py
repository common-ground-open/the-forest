# SPDX-License-Identifier: Apache-2.0
"""grove-packet.v1 (Draft 0.2) reference core for the v1.1 Conformance Delta Pack.

Python 3.9+ standard library only. Pure-Python Ed25519 (RFC 8032) with the
strict acceptance policy of RFC-0001 Draft 0.2 section 5.4.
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


class GPError(Exception):
    def __init__(self, code, detail=""):
        Exception.__init__(self, code + (": " + detail if detail else ""))
        self.code = code
        self.detail = detail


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
    if not _is_int(q) or q < 2 or q > len(set(keeper_devs.values())):
        raise GPError("E_GENESIS_QUORUM", "quorum must be >= 2 and <= distinct keeper members")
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
class Grove:
    """mode='intake': disclosures + vault available, annotations computed.
    mode='replay': annotations taken from the recorded log, no vault."""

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
        self.by_key = {}
        self.ids = []
        self.intents = {}
        self.contracts = {}
        self.erasable = {}
        self.tainted = []
        self.vault = copy.deepcopy(vault) if vault is not None else None
        if mode == "intake":
            self._vault_check(self.epoch, cfg["epoch"]["commit"])

    # ---- helpers
    def _vault_check(self, epoch, commit):
        k = (self.vault or {}).get("match_keys", {}).get(epoch)
        if k is None or epoch_commit(epoch, b64d(k)) != commit:
            raise GPError("E_EPOCH_KEY_MISMATCH")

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

    def _snapshot(self):
        return copy.deepcopy({k: v for k, v in self.__dict__.items() if k not in ("cfg",)})

    def _restore(self, s):
        self.__dict__.update(s)

    def state(self):
        return {
            "v": "gp-state-v1", "grove": self.grove, "log_size": self.log_size,
            "head": self.head.hex(), "epoch": self.epoch, "epochs": self.epochs,
            "registry": self.registry, "intents": self.intents, "erasable": self.erasable,
            "tainted": sorted(self.tainted), "entities": {}, "discrepancies": [], "claims": {},
        }

    def state_hash(self):
        return sha256(jcs(self.state())).hex()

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
        check_schema(p)
        if p["kind"] not in self.cfg["kinds"]:
            raise GPError("E_KIND")
        verify_packet_crypto(p)
        key = p["issuer"]["key"]
        r = self.registry.get(key)
        if r is None or idx < r["from"]:
            raise GPError("E_ROLE_UNENROLLED", "key not enrolled")
        if r["until"] is not None and idx >= r["until"]:
            raise GPError("E_KEY_REVOKED")
        need = self._required_role(p, r, idx)
        if need is not None and not any(x in r["roles"] for x in need):
            raise GPError("E_ROLE_UNENROLLED", "role not enrolled for this kind")
        aud = p["audience"]
        if aud["grove"] != self.grove or aud["ring"] != self.cfg["ring"]:
            raise GPError("E_AUDIENCE")
        if aud["epoch"] != self.epoch:
            raise GPError("E_EPOCH_MISMATCH")
        last = self.chains.get(key)
        exp_seq, exp_prev = (0, None) if last is None else (last[0] + 1, last[1])
        if p["chain"]["seq"] != exp_seq or p["chain"]["prev"] != exp_prev:
            raise GPError("E_CHAIN")
        if p["id"] in self.ids:
            raise GPError("E_CHAIN", "duplicate")
        # disclosures
        discs = {}
        sd_all = _collect_sd(p["body"], set())
        for disc in entry.get("disclosures", []):
            name, value = open_disclosure(disc)
            dg = disclosure_digest(disc)
            if dg not in sd_all or dg in discs:
                raise GPError("E_DISCLOSURE")
            discs[dg] = (name, value, disc)
        annot = {}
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
        # append
        rec = {"log_index": idx, "packet": p["id"], "intake": annot}
        self.head = sha256(PREFIX_LOG + self.head + sha256(jcs(rec)))
        self.log_size = idx + 1
        self.chains[key] = (p["chain"]["seq"], p["id"])
        self.by_key.setdefault(key, []).append([idx, p["id"]])
        self.ids.append(p["id"])
        return rec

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
        live = {r["member_id"] for r in self.registry.values()
                if "keeper" in r["roles"] and r["until"] is None}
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
                    self.vault["data"].pop(dg, None)
        elif it["op"] == "enroll_keeper":
            self._new_binding(tgt["member_id"], tgt["device_id"], tgt["key"], tgt["roles"], idx + 1)
        elif it["op"] == "rotate_epoch":
            new, old = tgt["epoch"], self.epoch
            live = sorted(d for d, e in self.erasable.items() if e["status"] == "live")
            if self.mode == "intake":
                self._vault_check(new, tgt["commit"])
                nk = b64d(self.vault["match_keys"][new])
                retag = []
                for dg in live:
                    name, value = open_disclosure(self.vault["data"][dg])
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
