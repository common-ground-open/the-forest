# SPDX-License-Identifier: Apache-2.0
"""Strict I-JSON parsing, RFC 8785 JCS, strict base64url, NFC checks.

Pure standard library. Behaviour is mirrored byte-for-byte by js/src/codec.mjs.
"""
import base64
import decimal
import math
import re
import unicodedata

from .errors import GPError

MAX_SAFE_INT = 2 ** 53 - 1
MAX_DEPTH = 64

# ---------------------------------------------------------------------------
# Strict JSON parser (RFC 8259 grammar + RFC 7493 I-JSON restrictions)
#   * input must be valid UTF-8, no BOM
#   * duplicate member names rejected        -> E_JSON_DUPLICATE_KEY
#   * lone surrogate escapes rejected        -> E_JSON_LONE_SURROGATE
#   * integer literals beyond +/-(2^53-1)    -> E_JSON_NUMBER_RANGE
#   * literals overflowing IEEE-754 double   -> E_JSON_NUMBER_RANGE
#   * nesting deeper than 64                 -> E_JSON_DEPTH
#   * everything else malformed              -> E_JSON_SYNTAX
# Integer literals are returned as int (exactly representable as doubles by the
# range rule), all other numbers as float. JCS treats both as IEEE-754 doubles.
# ---------------------------------------------------------------------------

_WS = " \t\n\r"
_NUM_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?", re.ASCII)
_HEX4 = re.compile(r"[0-9A-Fa-f]{4}", re.ASCII)
_ESC = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


class _Parser:
    def __init__(self, text):
        self.s = text
        self.i = 0
        self.n = len(text)

    def fail(self, code="E_JSON_SYNTAX", msg="malformed JSON"):
        raise GPError(code, "", "%s at offset %d" % (msg, self.i))

    def ws(self):
        s, i, n = self.s, self.i, self.n
        while i < n and s[i] in _WS:
            i += 1
        self.i = i

    def value(self, depth):
        if depth > MAX_DEPTH:
            self.fail("E_JSON_DEPTH", "nesting too deep")
        self.ws()
        if self.i >= self.n:
            self.fail()
        c = self.s[self.i]
        if c == "{":
            return self.obj(depth)
        if c == "[":
            return self.arr(depth)
        if c == '"':
            return self.string()
        if c == "-" or "0" <= c <= "9":
            return self.number()
        for lit, val in (("true", True), ("false", False), ("null", None)):
            if self.s.startswith(lit, self.i):
                self.i += len(lit)
                return val
        self.fail()

    def obj(self, depth):
        self.i += 1
        out = {}
        self.ws()
        if self.i < self.n and self.s[self.i] == "}":
            self.i += 1
            return out
        while True:
            self.ws()
            if self.i >= self.n or self.s[self.i] != '"':
                self.fail()
            k = self.string()
            if k in out:
                self.fail("E_JSON_DUPLICATE_KEY", "duplicate member name")
            self.ws()
            if self.i >= self.n or self.s[self.i] != ":":
                self.fail()
            self.i += 1
            out[k] = self.value(depth + 1)
            self.ws()
            if self.i >= self.n:
                self.fail()
            c = self.s[self.i]
            self.i += 1
            if c == ",":
                continue
            if c == "}":
                return out
            self.i -= 1
            self.fail()

    def arr(self, depth):
        self.i += 1
        out = []
        self.ws()
        if self.i < self.n and self.s[self.i] == "]":
            self.i += 1
            return out
        while True:
            out.append(self.value(depth + 1))
            self.ws()
            if self.i >= self.n:
                self.fail()
            c = self.s[self.i]
            self.i += 1
            if c == ",":
                continue
            if c == "]":
                return out
            self.i -= 1
            self.fail()

    def string(self):
        s, n = self.s, self.n
        self.i += 1
        buf = []
        while True:
            if self.i >= n:
                self.fail()
            c = s[self.i]
            if c == '"':
                self.i += 1
                return "".join(buf)
            if c == "\\":
                self.i += 1
                if self.i >= n:
                    self.fail()
                e = s[self.i]
                if e in _ESC:
                    buf.append(_ESC[e])
                    self.i += 1
                    continue
                if e != "u":
                    self.fail()
                cu = self._hex4(self.i + 1)
                self.i += 5
                if 0xD800 <= cu <= 0xDBFF:
                    if s.startswith("\\u", self.i):
                        lo = self._hex4(self.i + 2)
                        if 0xDC00 <= lo <= 0xDFFF:
                            self.i += 6
                            buf.append(chr(0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)))
                            continue
                    self.fail("E_JSON_LONE_SURROGATE", "lone surrogate escape")
                if 0xDC00 <= cu <= 0xDFFF:
                    self.fail("E_JSON_LONE_SURROGATE", "lone surrogate escape")
                buf.append(chr(cu))
                continue
            if ord(c) < 0x20:
                self.fail()
            buf.append(c)
            self.i += 1

    def _hex4(self, at):
        m = _HEX4.match(self.s, at)
        if not m:
            self.i = at
            self.fail()
        return int(m.group(0), 16)

    def number(self):
        m = _NUM_RE.match(self.s, self.i)
        if not m or m.end() == self.i:
            self.fail()
        lit = m.group(0)
        self.i = m.end()
        if m.group(1) is None and m.group(2) is None:
            v = int(lit)
            if abs(v) > MAX_SAFE_INT:
                self.fail("E_JSON_NUMBER_RANGE", "integer outside +/-(2^53-1)")
            return v
        v = float(lit)
        if math.isinf(v):
            self.fail("E_JSON_NUMBER_RANGE", "number overflows double")
        return v


def parse_json_bytes(data):
    """Parse UTF-8 JSON bytes strictly."""
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogatepass")
    if data[:3] == b"\xef\xbb\xbf":
        raise GPError("E_JSON_SYNTAX", "", "byte order mark not allowed")
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise GPError("E_JSON_UTF8", "", "input is not valid UTF-8")
    p = _Parser(text)
    v = p.value(1)
    p.ws()
    if p.i != p.n:
        p.fail()
    return v


def parse_json(text):
    return parse_json_bytes(text.encode("utf-8", "surrogatepass") if isinstance(text, str) else text)


# ---------------------------------------------------------------------------
# RFC 8785 JSON Canonicalization Scheme
# ---------------------------------------------------------------------------

def es6_number(x):
    """ECMAScript Number::toString for a finite double (RFC 8785 section 3.2.2.3)."""
    if isinstance(x, bool):
        raise GPError("E_JCS_TYPE", "", "bool is not a number")
    x = float(x)
    if math.isnan(x) or math.isinf(x):
        raise GPError("E_JCS_NUMBER", "", "NaN/Infinity not representable")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    # repr() is the shortest round-tripping decimal (David Gay), same digit
    # selection rule as ECMAScript Number::toString.
    t = decimal.Decimal(repr(abs(x))).as_tuple()
    digits = "".join(str(d) for d in t.digits).rstrip("0") or "0"
    exp = t.exponent + (len(t.digits) - len(digits))
    k = len(digits)
    n = k + exp
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        es = ("+" if e >= 0 else "-") + str(abs(e))
        out = (digits if k == 1 else digits[0] + "." + digits[1:]) + "e" + es
    return sign + out


def _jcs_string(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif o < 0x20:
            out.append({8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}.get(o, "\\u%04x" % o))
        elif 0xD800 <= o <= 0xDFFF:
            raise GPError("E_JSON_LONE_SURROGATE", "", "lone surrogate in string")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_key(s):
    return s.encode("utf-16-be", "surrogatepass")


def jcs(v):
    """Return the RFC 8785 canonical JSON text (str) of a JSON value."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        if isinstance(v, int) and abs(v) > MAX_SAFE_INT:
            raise GPError("E_JSON_NUMBER_RANGE", "", "integer outside +/-(2^53-1)")
        return es6_number(v)
    if isinstance(v, str):
        return _jcs_string(v)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v.keys(), key=_utf16_key)
        return "{" + ",".join(_jcs_string(k) + ":" + jcs(v[k]) for k in keys) + "}"
    raise GPError("E_JCS_TYPE", "", "unsupported type %r" % type(v))


def jcs_bytes(v):
    return jcs(v).encode("utf-8")


def sort_keys_utf16(keys):
    return sorted(keys, key=_utf16_key)


# ---------------------------------------------------------------------------
# Strict unpadded base64url (RFC 4648 section 5, no '=' , canonical bits)
# ---------------------------------------------------------------------------

_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*", re.ASCII)


def b64u_encode(b):
    return base64.urlsafe_b64encode(bytes(b)).decode("ascii").rstrip("=")


def b64u_decode(s):
    """Decode strictly: alphabet only, no padding, len%4 != 1, zero trailing bits."""
    if not isinstance(s, str) or not _B64URL_RE.fullmatch(s) or len(s) % 4 == 1:
        raise GPError("E_B64", "", "not canonical unpadded base64url")
    out = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u_encode(out) != s:
        raise GPError("E_B64", "", "non-zero trailing bits in base64url")
    return out


def b64u_is(s, nbytes):
    try:
        return len(b64u_decode(s)) == nbytes
    except GPError:
        return False


# ---------------------------------------------------------------------------
# Unicode NFC
# ---------------------------------------------------------------------------

def is_nfc(s):
    return unicodedata.normalize("NFC", s) == s


def first_non_nfc(v, path=""):
    """Return JSON Pointer of the first non-NFC string or member name, or None."""
    if isinstance(v, str):
        return None if is_nfc(v) else path
    if isinstance(v, list):
        for i, x in enumerate(v):
            r = first_non_nfc(x, path + "/" + str(i))
            if r is not None:
                return r
        return None
    if isinstance(v, dict):
        for k in sort_keys_utf16(v.keys()):
            p = path + "/" + ptr_escape(k)
            if not is_nfc(k):
                return p
            r = first_non_nfc(v[k], p)
            if r is not None:
                return r
    return None


def ptr_escape(seg):
    return seg.replace("~", "~0").replace("/", "~1")


def ptr_unescape(seg):
    return seg.replace("~1", "/").replace("~0", "~")


def ptr_split(ptr):
    if ptr == "":
        return []
    if not ptr.startswith("/"):
        raise GPError("E_POINTER", ptr, "JSON Pointer must start with '/'")
    return [ptr_unescape(x) for x in ptr[1:].split("/")]
