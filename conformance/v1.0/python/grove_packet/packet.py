# SPDX-License-Identifier: Apache-2.0
"""grove-packet.v1 schema, IDs, signing, verification and selective redaction.

The check ORDER in verify() is normative: a conforming verifier reports the
error code of the first failing check (see SPEC.md section 9).
"""
import calendar
import hashlib
import os
import re

from . import ed25519
from .codec import (b64u_decode, b64u_encode, b64u_is, first_non_nfc, jcs,
                    jcs_bytes, parse_json, parse_json_bytes, ptr_escape,
                    ptr_split, sort_keys_utf16)
from .errors import GPError

GP = "grove-packet.v1"
SIG_DOMAIN = b"grove-packet.v1/sig\n"
MAX_PACKET_BYTES = 65536
MAX_SAFE_INT = 2 ** 53 - 1

TOP_REQUIRED = ["gp", "id", "kind", "issuer", "audience", "issued_at", "chain",
                "body", "provenance", "sig"]
TOP_OPTIONAL = ["refs", "sd", "ext"]
CORE_KINDS = ["decision", "pin", "evidence", "receipt", "intent", "approval",
              "revoke", "key"]
ROLES = ["steward", "keeper", "approver", "verifier"]

RE_ID = re.compile(r"gp1:sha256:[0-9a-f]{64}", re.ASCII)
RE_EXT_KIND = re.compile(r"x-[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+/[a-z0-9]+(?:-[a-z0-9]+)*", re.ASCII)
RE_KEY = re.compile(r"ed25519:[A-Za-z0-9_-]{43}", re.ASCII)
RE_GROVE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
RE_TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z", re.ASCII)
RE_REL = re.compile(r"[a-z][a-z0-9_]{0,31}", re.ASCII)
RE_EXT_KEY = re.compile(r"x-[a-z0-9][a-z0-9._/-]*", re.ASCII)
RE_SIG = re.compile(r"[A-Za-z0-9_-]{86}", re.ASCII)
RE_DIGEST = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _is_int(v, lo, hi):
    return _is_num(v) and float(v).is_integer() and lo <= v <= hi


def _is_str(v):
    return isinstance(v, str) and len(v) > 0


def is_timestamp(v):
    if not isinstance(v, str):
        return False
    m = RE_TIME.fullmatch(v)
    if not m:
        return False
    y, mo, d, h, mi, s = (int(x) for x in m.groups())
    if not (1970 <= y <= 9999 and 1 <= mo <= 12 and h <= 23 and mi <= 59 and s <= 59):
        return False
    return 1 <= d <= calendar.monthrange(y, mo)[1]


def is_key(v):
    return isinstance(v, str) and RE_KEY.fullmatch(v) is not None and b64u_is(v[8:], 32)


def is_id(v):
    return isinstance(v, str) and RE_ID.fullmatch(v) is not None


def _closed(v, path, required, optional=()):
    if not isinstance(v, dict):
        raise GPError("E_SCHEMA", path, "expected object")
    allowed = set(required) | set(optional)
    for k in v:
        if k not in allowed:
            raise GPError("E_SCHEMA_UNKNOWN_KEY", path + "/" + ptr_escape(k), "unknown member")
    for k in required:
        if k not in v:
            raise GPError("E_SCHEMA_MISSING", path + "/" + k, "missing member")


# ---------------------------------------------------------------------------
# Kind body schemas.
#   required: must be present in the clear
#   optional: may be present in the clear or withheld via _sd (unless listed
#             in never_withheld)
# ---------------------------------------------------------------------------

def _enum(*vals):
    return lambda v: isinstance(v, str) and v in vals


def _any(v):
    return True


def _match_tags(v):
    return (isinstance(v, list) and 1 <= len(v) <= 256
            and all(isinstance(t, str) and RE_DIGEST.fullmatch(t) and b64u_is(t, 32) for t in v)
            and len(set(v)) == len(v))


BODY_SCHEMAS = {
    "decision": {"required": {"title": _is_str, "statement": _is_str},
                 "optional": {"rationale": _is_str, "status": _enum("proposed", "adopted", "rejected")}},
    "pin": {"required": {"title": _is_str},
            "optional": {"capture": _is_str, "source": _is_str, "captured_at": is_timestamp}},
    "evidence": {"required": {"tier": _enum("contract", "probe", "field"), "claim": _is_str},
                 "optional": {"predicate": _is_str, "method": _is_str, "data": _any,
                              "observed_at": is_timestamp}},
    "receipt": {"required": {"verdict": _enum("falsified_in_validation", "survived_validation", "inconclusive")},
                "optional": {"summary": _is_str, "notes": _is_str}},
    "intent": {"required": {"action": _enum("config", "erase", "publish", "act"), "summary": _is_str},
               "optional": {"detail": _any, "match_tags": _match_tags},
               "never_withheld": ["match_tags"]},
    "approval": {"required": {"decision": _enum("approve", "reject")},
                 "optional": {"note": _is_str}},
    "revoke": {"required": {"reason": _enum("superseded", "mistaken", "key_compromise")},
               "optional": {"note": _is_str}},
    "key": {"required": {"op": _enum("enroll", "rotate", "retire"), "key": is_key,
                         "role": _enum(*ROLES)},
            "optional": {"note": _is_str}},
}
REQUIRED_REF = {"receipt": "verifies", "approval": "approves", "revoke": "revokes"}


def is_core_or_ext_kind(k):
    return isinstance(k, str) and (k in CORE_KINDS or RE_EXT_KIND.fullmatch(k) is not None)


# ---------------------------------------------------------------------------
# _sd structure
# ---------------------------------------------------------------------------

def iter_sd(body, path="/body"):
    """Yield (object_pointer, obj) for every object inside body having _sd."""
    if isinstance(body, dict):
        if "_sd" in body:
            yield path, body
        for k in sort_keys_utf16(body.keys()):
            if k != "_sd":
                for r in iter_sd(body[k], path + "/" + ptr_escape(k)):
                    yield r
    elif isinstance(body, list):
        for i, x in enumerate(body):
            for r in iter_sd(x, path + "/" + str(i)):
                yield r


def _check_sd_structure(body):
    seen = set()
    found = False
    for path, obj in iter_sd(body):
        found = True
        arr = obj["_sd"]
        p = path + "/_sd"
        if not isinstance(arr, list) or len(arr) == 0:
            raise GPError("E_SD_FORMAT", p, "_sd must be a non-empty array")
        for d in arr:
            if not (isinstance(d, str) and RE_DIGEST.fullmatch(d) and b64u_is(d, 32)):
                raise GPError("E_SD_FORMAT", p, "_sd element is not a base64url SHA-256 digest")
        for d in arr:
            if d in seen:
                raise GPError("E_SD_DUPLICATE_DIGEST", p, "duplicate digest")
            seen.add(d)
        for a, b in zip(arr, arr[1:]):
            if not a < b:
                raise GPError("E_SD_UNSORTED", p, "_sd must be sorted ascending")
        if len(arr) % 4 != 0:
            raise GPError("E_SD_PADDING", p, "_sd length must be a multiple of 4")
    return found


def all_sd_digests(body):
    out = []
    for _, obj in iter_sd(body):
        out.extend(obj["_sd"])
    return sorted(out)


# ---------------------------------------------------------------------------
# Structural validation (checks 2..18 of SPEC section 9)
# ---------------------------------------------------------------------------

def validate_structure(p):
    if not isinstance(p, dict):
        raise GPError("E_SCHEMA_TYPE", "", "packet must be a JSON object")
    bad = first_non_nfc(p)
    if bad is not None:
        raise GPError("E_NFC", bad, "string is not NFC-normalized")
    if len(jcs_bytes(p)) > MAX_PACKET_BYTES:
        raise GPError("E_SIZE", "", "canonical packet exceeds 65536 bytes")
    _closed(p, "", TOP_REQUIRED, TOP_OPTIONAL)
    if p["gp"] != GP:
        raise GPError("E_GP_VERSION", "/gp", "unsupported protocol version")
    if not is_id(p["id"]):
        raise GPError("E_SCHEMA", "/id", "malformed id")
    kind = p["kind"]
    if not isinstance(kind, str):
        raise GPError("E_SCHEMA", "/kind", "kind must be a string")
    if not is_core_or_ext_kind(kind):
        raise GPError("E_KIND_UNKNOWN", "/kind", "unknown kind")
    _closed(p["issuer"], "/issuer", ["key", "role"])
    if not is_key(p["issuer"]["key"]):
        raise GPError("E_SCHEMA", "/issuer/key", "malformed key")
    if p["issuer"]["role"] not in ROLES:
        raise GPError("E_SCHEMA", "/issuer/role", "unknown role")
    _closed(p["audience"], "/audience", ["grove", "ring"])
    g = p["audience"]["grove"]
    if not (isinstance(g, str) and RE_GROVE.fullmatch(g)):
        raise GPError("E_SCHEMA", "/audience/grove", "malformed grove")
    if not _is_int(p["audience"]["ring"], 0, 3):
        raise GPError("E_SCHEMA", "/audience/ring", "ring must be integer 0..3")
    if not is_timestamp(p["issued_at"]):
        raise GPError("E_TIME_FORMAT", "/issued_at", "issued_at must be RFC 3339 UTC whole seconds")
    _closed(p["chain"], "/chain", ["seq", "prev"])
    seq, prev = p["chain"]["seq"], p["chain"]["prev"]
    if not _is_int(seq, 0, MAX_SAFE_INT):
        raise GPError("E_SCHEMA", "/chain/seq", "seq must be a non-negative integer")
    if not (prev is None or is_id(prev)):
        raise GPError("E_SCHEMA", "/chain/prev", "prev must be null or a packet id")
    if (seq == 0) != (prev is None):
        raise GPError("E_CHAIN_GENESIS", "/chain", "prev is null iff seq is 0")
    if "refs" in p:
        refs = p["refs"]
        if not isinstance(refs, list) or not (1 <= len(refs) <= 64):
            raise GPError("E_SCHEMA", "/refs", "refs must be an array of 1..64 entries")
        seen = set()
        for i, r in enumerate(refs):
            _closed(r, "/refs/%d" % i, ["rel", "id"])
            if not (isinstance(r["rel"], str) and RE_REL.fullmatch(r["rel"])):
                raise GPError("E_SCHEMA", "/refs/%d/rel" % i, "malformed rel")
            if not is_id(r["id"]):
                raise GPError("E_SCHEMA", "/refs/%d/id" % i, "malformed id")
            t = (r["rel"], r["id"])
            if t in seen:
                raise GPError("E_REFS_DUPLICATE", "/refs/%d" % i, "duplicate ref")
            seen.add(t)
    if "sd" in p:
        _closed(p["sd"], "/sd", ["alg"])
        if p["sd"]["alg"] != "sha-256":
            raise GPError("E_SD_ALG", "/sd/alg", "unsupported sd alg")
    _closed(p["provenance"], "/provenance", ["authored_by", "ai_assist", "gate"])
    pv = p["provenance"]
    if pv["authored_by"] not in ("human", "agent", "mixed"):
        raise GPError("E_SCHEMA", "/provenance/authored_by", "bad authored_by")
    if not isinstance(pv["ai_assist"], bool):
        raise GPError("E_SCHEMA", "/provenance/ai_assist", "ai_assist must be boolean")
    if pv["gate"] not in ("none", "human_review", "two_person"):
        raise GPError("E_SCHEMA", "/provenance/gate", "bad gate")
    if pv["authored_by"] in ("agent", "mixed") and pv["ai_assist"] is not True:
        raise GPError("E_PROVENANCE_INCONSISTENT", "/provenance", "agent/mixed authorship requires ai_assist=true")
    if "ext" in p:
        if not isinstance(p["ext"], dict):
            raise GPError("E_SCHEMA", "/ext", "ext must be an object")
        for k in sort_keys_utf16(p["ext"].keys()):
            if not RE_EXT_KEY.fullmatch(k):
                raise GPError("E_EXT_KEY", "/ext/" + ptr_escape(k), "ext keys must match x-*")
    _closed(p["sig"], "/sig", ["alg", "value"])
    if p["sig"]["alg"] != "Ed25519":
        raise GPError("E_SIG_ALG", "/sig/alg", "sig alg must be Ed25519")
    sv = p["sig"]["value"]
    if not (isinstance(sv, str) and RE_SIG.fullmatch(sv) and b64u_is(sv, 64)):
        raise GPError("E_SCHEMA", "/sig/value", "sig value must be canonical base64url of 64 bytes")
    body = p["body"]
    if not isinstance(body, dict):
        raise GPError("E_SCHEMA", "/body", "body must be an object")
    has_sd = _check_sd_structure(body)
    if has_sd and "sd" not in p:
        raise GPError("E_SD_MISSING_ALG", "/sd", "_sd present but sd missing")
    if not has_sd and "sd" in p:
        raise GPError("E_SD_UNUSED", "/sd", "sd present but no _sd in body")
    _validate_body(kind, body, p.get("refs", []))


def _validate_body(kind, body, refs):
    sch = BODY_SCHEMAS.get(kind)
    if sch is None:
        return  # extension kind: opaque object body
    req, opt = sch["required"], sch["optional"]
    for k in body:
        if k != "_sd" and k not in req and k not in opt:
            raise GPError("E_BODY_UNKNOWN_KEY", "/body/" + ptr_escape(k), "unknown body member")
    if kind == "evidence" and body.get("tier") == "contract" and "predicate" not in body and "_sd" in body:
        raise GPError("E_SD_CONTRACT_PREDICATE_WITHHELD", "/body/predicate", "contracts must not withhold predicate")
    for k in req:
        if k not in body:
            raise GPError("E_BODY_MISSING", "/body/" + k, "missing required body member")
    if kind == "evidence" and body["tier"] == "contract" and "predicate" not in body:
        raise GPError("E_BODY_MISSING", "/body/predicate", "contract evidence requires predicate")
    if kind == "intent":
        if body.get("action") == "erase" and "match_tags" not in body:
            raise GPError("E_BODY_MISSING", "/body/match_tags", "erase intents require match_tags")
        if body.get("action") != "erase" and "match_tags" in body:
            raise GPError("E_SCHEMA", "/body/match_tags", "match_tags only allowed on erase intents")
    for k in sort_keys_utf16(body.keys()):
        if k == "_sd":
            continue
        check = req.get(k) or opt.get(k)
        if not check(body[k]):
            raise GPError("E_SCHEMA", "/body/" + ptr_escape(k), "invalid body member value")
    rel = REQUIRED_REF.get(kind)
    if rel is not None and sum(1 for r in refs if r["rel"] == rel) != 1:
        raise GPError("E_REFS_REQUIRED", "/refs", "kind %s requires exactly one '%s' ref" % (kind, rel))


# ---------------------------------------------------------------------------
# Canonical ID and signature
# ---------------------------------------------------------------------------

def body_of(p):
    return {k: v for k, v in p.items() if k not in ("id", "sig")}


def digest_of(p):
    return hashlib.sha256(jcs_bytes(body_of(p))).digest()


def id_from_digest(d):
    return "gp1:sha256:" + d.hex()


def sig_message(d):
    return SIG_DOMAIN + d


def key_bytes(keystr):
    return b64u_decode(keystr[len("ed25519:"):])


def key_string(pub):
    return "ed25519:" + b64u_encode(pub)


def sign_packet(unsigned, seed, validate=True):
    """unsigned: packet without id/sig. Returns a new signed packet dict."""
    p = dict(unsigned)
    p.pop("id", None)
    p.pop("sig", None)
    d = digest_of(p)
    p["id"] = id_from_digest(d)
    p["sig"] = {"alg": "Ed25519", "value": b64u_encode(ed25519.sign(seed, sig_message(d)))}
    if validate:
        validate_structure(p)
    return p


def sign_trace(unsigned, seed):
    p = dict(unsigned)
    d = digest_of(p)
    signed = sign_packet(unsigned, seed)
    return {"canonical_body": jcs(body_of(p)), "digest": d.hex(),
            "msg": sig_message(d).hex(), "id": signed["id"],
            "sig": signed["sig"]["value"], "packet_jcs": jcs(signed)}, signed


# ---------------------------------------------------------------------------
# Selective disclosure (_sd)
# ---------------------------------------------------------------------------

def make_disclosure(salt16, name, value):
    if len(salt16) != 16:
        raise GPError("E_SD_DISCLOSURE_FORMAT", "", "salt must be 16 bytes")
    return b64u_encode(jcs_bytes([b64u_encode(salt16), name, value]))


def disclosure_digest(disclosure):
    return b64u_encode(hashlib.sha256(disclosure.encode("ascii")).digest())


def random_decoy(rng=os.urandom):
    return b64u_encode(hashlib.sha256(rng(32)).digest())


def _resolve_parent(body, segs):
    obj = body
    for s in segs[:-1]:
        if isinstance(obj, list):
            obj = obj[int(s)]
        else:
            obj = obj[s]
    return obj


def redact(body, pointers, salts=None, decoys=None, rng=os.urandom):
    """Withhold members of body. pointers are JSON Pointers relative to body
    (e.g. "/capture" or "/data/site"). Returns (new_body, disclosures).

    salts: optional list of 16-byte salts (one per pointer, in order).
    decoys: optional iterator of decoy digests (consumed per object in
            sorted-object-path order). Defaults to fresh random decoys.
    """
    import copy
    body = copy.deepcopy(body)
    disclosures = []
    per_obj = {}
    for i, ptr in enumerate(pointers):
        segs = ptr_split(ptr)
        if not segs:
            raise GPError("E_POINTER", ptr, "cannot redact the body itself")
        parent = _resolve_parent(body, segs)
        name = segs[-1]
        if not isinstance(parent, dict) or name not in parent or name == "_sd":
            raise GPError("E_POINTER", ptr, "pointer must name an object member")
        salt = salts[i] if salts is not None else rng(16)
        disc = make_disclosure(salt, name, parent.pop(name))
        disclosures.append(disc)
        objptr = "/".join(ptr.split("/")[:-1])
        per_obj.setdefault(objptr, (parent, []))[1].append(disclosure_digest(disc))
    dec = iter(decoys) if decoys is not None else None
    for objptr in sort_keys_utf16(per_obj.keys()):
        parent, digs = per_obj[objptr]
        allv = list(parent.get("_sd", [])) + digs
        while len(allv) % 4 != 0:
            allv.append(next(dec) if dec is not None else random_decoy(rng))
        parent["_sd"] = sorted(allv)
    return body, disclosures


def _locate_digest(body, digest):
    for path, obj in iter_sd(body):
        if digest in obj["_sd"]:
            return path, obj
    return None, None


def verify_disclosures(p, disclosures):
    """Check disclosures against a structurally valid packet.
    Returns dict JSON-Pointer -> disclosed value."""
    kind = p["kind"]
    body = p["body"]
    seen_digests = set()
    names_by_obj = {}
    out = {}
    for idx, disc in enumerate(disclosures):
        where = "/disclosures/%d" % idx
        if not isinstance(disc, str):
            raise GPError("E_SD_DISCLOSURE_FORMAT", where, "disclosure must be a string")
        try:
            raw = b64u_decode(disc)
        except GPError:
            raise GPError("E_SD_DISCLOSURE_FORMAT", where, "disclosure is not canonical base64url")
        try:
            arr = parse_json_bytes(raw)
        except GPError:
            raise GPError("E_SD_DISCLOSURE_FORMAT", where, "disclosure is not strict JSON")
        if not (isinstance(arr, list) and len(arr) == 3 and isinstance(arr[0], str)
                and b64u_is(arr[0], 16) and isinstance(arr[1], str) and arr[1] != ""
                and arr[1] != "_sd"):
            raise GPError("E_SD_DISCLOSURE_FORMAT", where, "disclosure must be [salt16, name, value]")
        if first_non_nfc(arr) is not None:
            raise GPError("E_NFC", where, "disclosure contains non-NFC text")
        if jcs_bytes(arr) != raw:
            raise GPError("E_SD_DISCLOSURE_NONCANONICAL", where, "disclosure JSON is not JCS-canonical")
        dg = disclosure_digest(disc)
        if dg in seen_digests:
            raise GPError("E_SD_DUPLICATE_DISCLOSURE", where, "disclosure supplied twice")
        seen_digests.add(dg)
        objpath, obj = _locate_digest(body, dg)
        if obj is None:
            raise GPError("E_SD_DISCLOSURE_UNMATCHED", where, "digest not present in any _sd")
        name, value = arr[1], arr[2]
        names = names_by_obj.setdefault(objpath, set())
        if name in obj or name in names:
            raise GPError("E_SD_NAME_COLLISION", where, "disclosed name collides")
        names.add(name)
        if objpath == "/body" and kind in BODY_SCHEMAS:
            sch = BODY_SCHEMAS[kind]
            if kind == "evidence" and name == "predicate" and body.get("tier") == "contract":
                raise GPError("E_SD_CONTRACT_PREDICATE_WITHHELD", where, "contracts must not withhold predicate")
            if name not in sch["optional"] or name in sch.get("never_withheld", ()):
                raise GPError("E_SD_FORBIDDEN_MEMBER", where, "member may not be withheld")
            if not sch["optional"][name](value):
                raise GPError("E_SCHEMA", where, "disclosed value invalid for member")
        out[objpath + "/" + ptr_escape(name)] = value
    return out


# ---------------------------------------------------------------------------
# pin rule: no unsalted hash of the original capture
# ---------------------------------------------------------------------------

def _strings(v, skip_sd=True):
    if isinstance(v, str):
        yield v
    elif isinstance(v, list):
        for x in v:
            for s in _strings(x, skip_sd):
                yield s
    elif isinstance(v, dict):
        for k in v:
            if skip_sd and k == "_sd":
                continue
            yield k
            for s in _strings(v[k], skip_sd):
                yield s


def check_pin_capture(p, disclosed):
    if p["kind"] != "pin":
        return
    cap = p["body"].get("capture", disclosed.get("/body/capture"))
    if not isinstance(cap, str):
        return
    h = hashlib.sha256(cap.encode("utf-8")).digest()
    needles = [h.hex(), b64u_encode(h)]
    for s in list(_strings(p["body"])) + list(_strings(p.get("ext", {}))) + \
            [x for k, v in disclosed.items() if k != "/body/capture" for x in _strings(v)]:
        low = s.lower()
        if needles[0] in low or needles[1] in s:
            raise GPError("E_PIN_CAPTURE_HASH", "/body", "pin carries an unsalted hash of its capture")


# ---------------------------------------------------------------------------
# Full verification
# ---------------------------------------------------------------------------

def verify_object(p, disclosures=None):
    validate_structure(p)
    d = digest_of(p)
    if id_from_digest(d) != p["id"]:
        raise GPError("E_ID_MISMATCH", "/id", "id does not match canonical body")
    pub = key_bytes(p["issuer"]["key"])
    ed25519.verify(pub, sig_message(d), b64u_decode(p["sig"]["value"]))
    disclosed = verify_disclosures(p, disclosures or [])
    check_pin_capture(p, disclosed)
    return {"ok": True, "id": p["id"], "kind": p["kind"], "disclosed": disclosed}


def verify(text, disclosures=None):
    """Verify a packet given as JSON text/bytes. Returns result dict or raises GPError."""
    p = parse_json(text)
    res = verify_object(p, disclosures)
    res["packet"] = p
    return res


def try_verify(text, disclosures=None):
    try:
        r = verify(text, disclosures)
        return {"ok": True, "id": r["id"], "disclosed": r["disclosed"]}
    except GPError as e:
        return {"ok": False, "error": e.code, "path": e.path}
