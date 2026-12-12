# SPDX-License-Identifier: Apache-2.0
"""Deterministic export guards.

All patterns are ASCII-only and use explicit character classes so that Python
`re` (with re.ASCII) and ECMAScript RegExp (no `u` flag) behave identically.
`\\s`, `\\d`, `\\w` and `\\b` are deliberately NOT used: their meaning differs
between engines for non-ASCII input.
"""
import re

from .codec import b64u_decode, jcs_bytes, parse_json, parse_json_bytes
from .errors import GPError
from .packet import MAX_PACKET_BYTES, verify_object

GUARD_ORDER = ["schema", "no-local-uris", "no-unsalted-hashes", "secret-lint",
               "audience-fixed", "size"]

_F = re.ASCII
_FI = re.ASCII | re.IGNORECASE

LOCAL_URI_PATTERNS = [
    ("file-scheme", re.compile(r"(?<![A-Za-z0-9+.-])file:", _FI)),
    ("localhost", re.compile(r"(?<![A-Za-z0-9-])localhost(?![A-Za-z0-9-])", _FI)),
    ("loopback-ip", re.compile(r"(?<![0-9.])127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?![0-9])|\[::1\]", _F)),
    ("posix-path", re.compile(r"(?<![A-Za-z0-9_.:/~-])/(?:home|Users|root|var|etc|tmp|opt|usr|mnt|private|Volumes|srv)/", _F)),
    ("home-path", re.compile(r"(?<![A-Za-z0-9_])~/", _F)),
    ("windows-path", re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\", _F)),
    ("unc-path", re.compile(r"(?<![A-Za-z0-9\\])\\\\[A-Za-z0-9._-]+\\", _F)),
    ("local-row-id", re.compile(r"(?<![A-Za-z0-9_])(?:rowid|row_id|local_id|localid)[ \t]*[:=#][ \t]*[0-9]+", _FI)),
]

UNSALTED_HASH_PATTERN = re.compile(
    r"(?<![0-9A-Fa-f])(?<!gp1:sha256:)(?:[0-9A-Fa-f]{128}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])", _F)

SECRET_PATTERNS = [
    ("cloud-access-key-id", re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])", _F)),
    ("private-key-block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", _F)),
    ("vcs-token", re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36,}", _F)),
    ("chat-token", re.compile(r"(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,}", _F)),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", _F)),
    ("live-secret-key", re.compile(r"(?<![A-Za-z0-9])sk_live_[A-Za-z0-9]{16,}", _F)),
    ("credential-assignment", re.compile(
        r"(?<![A-Za-z0-9_])(?:api[_-]?key|secret|token|passwd|password)[ \t]*[:=][ \t]*[\"']?[A-Za-z0-9_/+=.-]{8,}", _FI)),
    ("us-ssn", re.compile(r"(?<![0-9-])(?!000|666|9[0-9][0-9])[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}(?![0-9-])", _F)),
]


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, list):
        for x in v:
            for s in _strings(x):
                yield s
    elif isinstance(v, dict):
        for k in v:
            if k == "_sd":
                continue
            yield k
            for s in _strings(v[k]):
                yield s


def _content_strings(p, disclosures):
    out = []
    if isinstance(p, dict):
        out.extend(_strings(p.get("body")))
        out.extend(_strings(p.get("ext")))
    for d in disclosures or []:
        try:
            arr = parse_json_bytes(b64u_decode(d))
        except GPError:
            continue
        if isinstance(arr, list) and len(arr) == 3:
            out.extend(_strings(arr[1:]))
    return out


def scan(strings, patterns):
    hits = []
    for s in strings:
        for name, rx in patterns:
            if rx.search(s):
                hits.append(name)
    return sorted(set(hits))


def run_guards(text, context, disclosures=None):
    """Return {"failed": [guard names in canonical order], "detail": {...}}."""
    failed = []
    detail = {}
    try:
        p = parse_json(text)
    except GPError as e:
        return {"failed": ["schema"], "detail": {"schema": e.code}}
    try:
        verify_object(p, disclosures)
    except GPError as e:
        failed.append("schema")
        detail["schema"] = e.code
    strs = _content_strings(p, disclosures)
    h = scan(strs, LOCAL_URI_PATTERNS)
    if h:
        failed.append("no-local-uris")
        detail["no-local-uris"] = h
    if any(UNSALTED_HASH_PATTERN.search(s) for s in strs):
        failed.append("no-unsalted-hashes")
    h = scan(strs, SECRET_PATTERNS)
    if h:
        failed.append("secret-lint")
        detail["secret-lint"] = h
    aud = p.get("audience") if isinstance(p, dict) else None
    want = (context or {}).get("audience")
    if not (isinstance(aud, dict) and isinstance(want, dict)
            and aud.get("grove") == want.get("grove")
            and type(aud.get("ring")) in (int, float) and type(want.get("ring")) in (int, float)
            and aud.get("ring") == want.get("ring") and set(aud.keys()) == {"grove", "ring"}):
        failed.append("audience-fixed")
    try:
        if len(jcs_bytes(p)) > MAX_PACKET_BYTES:
            failed.append("size")
    except GPError:
        failed.append("size")
    return {"failed": [g for g in GUARD_ORDER if g in failed], "detail": detail}
