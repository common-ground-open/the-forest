# SPDX-License-Identifier: Apache-2.0
"""Export chains, separation of duties, erasure match tags and Reconcile."""
import hashlib
import hmac

from .codec import b64u_decode, b64u_encode, jcs, jcs_bytes, sort_keys_utf16
from .errors import GPError
from .packet import all_sd_digests, disclosure_digest, try_verify, verify, verify_disclosures

STATE_VERSION = "grove-packet.v1/state"


# ---------------------------------------------------------------------------
# Match tags (crypto-shredding index)
# ---------------------------------------------------------------------------

def match_tag(match_key, field_path, value):
    """HMAC-SHA-256(match_key, UTF-8(field_path) || 0x00 || UTF-8(JCS(value))).

    field_path is a JSON Pointer from the packet root, e.g. "/body/capture".
    The 0x00 separator removes the ambiguity of bare concatenation."""
    if "\x00" in field_path:
        raise GPError("E_POINTER", field_path, "field_path must not contain NUL")
    if len(match_key) < 32:
        raise GPError("E_MATCH_KEY", "", "match_key must be at least 32 bytes")
    msg = field_path.encode("utf-8") + b"\x00" + jcs_bytes(value)
    return b64u_encode(hmac.new(match_key, msg, hashlib.sha256).digest())


# ---------------------------------------------------------------------------
# Export chain verification
# ---------------------------------------------------------------------------

def verify_chain(packets):
    """packets: verified packet dicts (any order, duplicates allowed).
    Chains are per (issuer.key, audience.grove)."""
    by_id = {}
    resends = 0
    for p in packets:
        if p["id"] in by_id:
            resends += 1
        else:
            by_id[p["id"]] = p
    groups = {}
    for p in by_id.values():
        g = groups.setdefault((p["issuer"]["key"], p["audience"]["grove"]), {})
        g.setdefault(int(p["chain"]["seq"]), []).append(p)
    applied, held, quarantined, events = [], [], set(), []
    for (key, grove) in sorted(groups.keys()):
        seqmap = groups[(key, grove)]
        forks = sorted(s for s, ps in seqmap.items() if len(ps) > 1)
        if forks:
            quarantined.add(key)
            for s in forks:
                events.append({"code": "E_CHAIN_FORK", "key": key, "grove": grove, "seq": s})
            continue
        top = max(seqmap.keys())
        prev_id = None
        for s in range(0, top + 1):
            if s not in seqmap:
                events.append({"code": "E_CHAIN_GAP", "key": key, "grove": grove, "seq": s})
                held.extend(p["id"] for t, ps in seqmap.items() if t > s for p in ps)
                break
            p = seqmap[s][0]
            if s > 0 and p["chain"]["prev"] != prev_id:
                events.append({"code": "E_CHAIN_PREV_MISMATCH", "key": key, "grove": grove, "seq": s})
                held.extend(q["id"] for t, ps in seqmap.items() if t >= s for q in ps)
                break
            applied.append(p["id"])
            prev_id = p["id"]
    # A quarantined key quarantines all of its packets in every grove.
    q_ids = sorted(i for i, p in by_id.items() if p["issuer"]["key"] in quarantined)
    applied = [i for i in applied if i not in set(q_ids)]
    held = [i for i in held if i not in set(q_ids)]
    events.sort(key=lambda e: (e["key"], e["grove"], e["seq"], e["code"]))
    return {"applied": sorted(applied), "held": sorted(held),
            "quarantined_keys": sorted(quarantined), "quarantined": q_ids,
            "resends": resends, "events": events}


# ---------------------------------------------------------------------------
# Reconcile
# ---------------------------------------------------------------------------

def _ref(p, rel):
    for r in p.get("refs", []):
        if r["rel"] == rel:
            return r["id"]
    return None


def _sort_ids(xs):
    return sorted(set(xs))


def reconcile(log, config, store=None):
    """Deterministic replay.

    log:    list of packet JSON texts (any order; resends allowed)
    config: {"grove": str, "match_key": base64url (optional)}
    store:  list of {"packet_id": id, "disclosure": str} (the shreddable
            disclosure store; never influences state)
    """
    grove = config["grove"]
    rejected = []
    verified = []
    for i, text in enumerate(log):
        r = try_verify(text)
        if not r["ok"]:
            rejected.append({"index": i, "error": r["error"]})
            continue
        verified.append(verify(text)["packet"])
    local = [p for p in verified if p["audience"]["grove"] == grove]
    foreign = len(verified) - len(local)
    ch = verify_chain(local)
    pk = {}
    for p in local:
        pk.setdefault(p["id"], p)
    applied = set(ch["applied"])

    revoked = set()
    for rid in sorted(applied):
        r = pk[rid]
        if r["kind"] != "revoke":
            continue
        tgt = _ref(r, "revokes")
        if tgt in applied and (pk[tgt]["issuer"]["key"] == r["issuer"]["key"]
                               or r["issuer"]["role"] == "keeper"):
            revoked.add(tgt)
    live = applied - revoked

    receipts = {}
    for rid in sorted(live):
        r = pk[rid]
        if r["kind"] != "receipt":
            continue
        tgt = _ref(r, "verifies")
        if tgt not in live:
            status = "dangling"
        elif pk[tgt]["kind"] != "evidence" or pk[tgt]["body"].get("tier") != "contract":
            status = "invalid_target"
        elif pk[tgt]["issuer"]["key"] == r["issuer"]["key"]:
            status = "void_r2"
        else:
            status = "counted"
        receipts[rid] = {"verifies": tgt, "verdict": r["body"]["verdict"], "status": status}

    approvals_for = {}
    for aid in sorted(live):
        a = pk[aid]
        if a["kind"] == "approval":
            approvals_for.setdefault(_ref(a, "approves"), []).append(a)

    intents = {}
    erase_tags = set()
    for iid in sorted(live):
        it = pk[iid]
        if it["kind"] != "intent":
            continue
        proposer = it["issuer"]["key"]
        apps = approvals_for.get(iid, [])
        flags = ["R1"] if any(a["issuer"]["key"] == proposer for a in apps) else []
        eligible = [a for a in apps if a["issuer"]["key"] != proposer]
        rejected_by = any(a["body"]["decision"] == "reject" for a in eligible)
        ok = [a for a in eligible if a["body"]["decision"] == "approve"]
        keepers = {a["issuer"]["key"] for a in ok if a["issuer"]["role"] == "keeper"}
        approvers = {a["issuer"]["key"] for a in ok if a["issuer"]["role"] == "approver"}
        unmet = []
        if not ok:
            unmet.append("NO_APPROVAL")
        if it["body"]["action"] in ("config", "erase") and len(keepers) < 2:
            unmet.append("R3")
        if int(it["audience"]["ring"]) == 1 and len(approvers) < 2:
            unmet.append("R4")
        status = "rejected" if rejected_by else ("authorized" if not unmet else "pending")
        intents[iid] = {"action": it["body"]["action"], "ring": it["audience"]["ring"],
                        "status": status, "flags": flags, "unmet": unmet}
        if status == "authorized" and it["body"]["action"] == "erase":
            erase_tags.update(it["body"]["match_tags"])

    keys = {}
    for kid in sorted(live, key=lambda i: (pk[i]["issued_at"], i)):
        k = pk[kid]
        if k["kind"] == "key":
            keys[k["body"]["key"]] = {"role": k["body"]["role"],
                                      "status": "retired" if k["body"]["op"] == "retire" else "active"}
    for qk in ch["quarantined_keys"]:
        keys[qk] = {"role": keys.get(qk, {}).get("role", "unknown"), "status": "quarantined"}

    withheld = {}
    for pid in sorted(live):
        ds = all_sd_digests(pk[pid]["body"])
        if ds:
            withheld[pid] = ds

    state = {
        "v": STATE_VERSION,
        "grove": grove,
        "applied": sorted(applied),
        "held": ch["held"],
        "quarantined_keys": ch["quarantined_keys"],
        "revoked": sorted(revoked),
        "intents": intents,
        "receipts": receipts,
        "keys": keys,
        "withheld": withheld,
        "erase_tags": sorted(erase_tags),
    }
    state_hash = "sha256:" + hashlib.sha256(jcs_bytes(state)).hexdigest()

    shredded, store_after = [], []
    mk = b64u_decode(config["match_key"]) if config.get("match_key") else None
    for entry in store or []:
        p = pk.get(entry["packet_id"])
        tag_hit = False
        if p is not None and mk is not None and erase_tags:
            try:
                disc = verify_disclosures(p, [entry["disclosure"]])
            except GPError:
                disc = {}
            for ptr, val in disc.items():
                if match_tag(mk, ptr, val) in erase_tags:
                    tag_hit = True
        if tag_hit:
            shredded.append(disclosure_digest(entry["disclosure"]))
        else:
            store_after.append(entry)
    return {"state": state, "state_hash": state_hash, "rejected": rejected,
            "resends": ch["resends"], "foreign": foreign, "events": ch["events"],
            "shredded": sorted(shredded), "store_after": store_after}
