# SPDX-License-Identifier: Apache-2.0
"""Deterministically regenerate vectors/12..14 from the Python reference.

Every expected outcome is asserted against the reference engine while the
vectors are built, so a hostile vector cannot be emitted unless the
reference rejects it with exactly the intended error code.
Synthetic data only (example.invalid, tree-named members).
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python"))
import gp_core as g  # noqa: E402

VEC = os.path.join(HERE, "..", "vectors")
T0 = 1797087600  # 2026-12-12T15:00:00Z


def ts(n):
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(T0 + 60 * n))


def seed_of(label):
    return hashlib.sha256(b"gp-delta-v1.1/seed/" + label.encode()).digest()


class Keys:
    def __init__(self):
        self.labels = {}

    def seed(self, label):
        if label not in self.labels:
            s = seed_of(label)
            self.labels[label] = {"seed_hex": s.hex(), "key": g.key_str(g.ed_public(s))}
        return bytes.fromhex(self.labels[label]["seed_hex"])

    def key(self, label):
        self.seed(label)
        return self.labels[label]["key"]


K = Keys()
VAULT_KEYS = {"ep-0001": hashlib.sha256(b"gp-delta-v1.1/match/ep-0001").digest(),
              "ep-0002": hashlib.sha256(b"gp-delta-v1.1/match/ep-0002").digest()}

KINDS = ["approval", "decision", "evidence", "intent", "key", "receipt", "revoke"]


def genesis(members, quorum=2, signers=None, ring=1, epoch_key=None):
    cfg = {
        "gp_genesis": "grove-packet.v1", "name": "Example Grove (example.invalid)", "ring": ring,
        "created_at": ts(0), "kinds": KINDS,
        "members": [{"member_id": m, "device_id": d, "key": K.key(d), "roles": r} for (m, d, r) in members],
        "keeper_quorum": quorum,
        "epoch": {"id": "ep-0001", "pack": "pack:inventory@3",
                  "commit": g.epoch_commit("ep-0001", epoch_key or VAULT_KEYS["ep-0001"])},
        "erasable": ["device.owner"],
    }
    signers = signers if signers is not None else [d for (m, d, r) in members if "keeper" in r][:2]
    return g.sign_genesis(cfg, [K.seed(s) for s in signers])


KEEPERS = [("m-ash", "ash-laptop", ["keeper"]), ("m-birch", "birch-laptop", ["keeper"]),
           ("m-birch", "birch-phone", ["keeper"]), ("m-cedar", "cedar-laptop", ["keeper"])]


def vault(keys=("ep-0001", "ep-0002")):
    return {"match_keys": {k: g.b64e(VAULT_KEYS[k]) for k in keys}, "data": {}}


class Builder:
    def __init__(self, gen, vlt="default"):
        vlt = vault() if vlt == "default" else vlt
        self.gen = gen
        self.vault0 = vlt
        self.grove = g.Grove(gen, vault=vlt)
        self.entries = []
        self.n = 1
        self.records = []
        self.checkpoints = []
        self.next_seq = {}

    def packet(self, signer, kind, body, epoch=None, issuer_extra=None, seq=None, prev=None, sd=False):
        key = K.key(signer)
        last = self.grove.chains.get(key)
        ep = None if last is None else last[1]
        if seq is None:
            es = self.next_seq.get(key, 0 if last is None else last[0] + 1)
            self.next_seq[key] = es + 1
        else:
            es = seq
            if es >= self.next_seq.get(key, 0):
                self.next_seq[key] = es + 1
        p = {"gp": "grove-packet.v1", "kind": kind, "issuer": dict(issuer_extra or {}),
             "audience": {"grove": self.grove.grove, "ring": self.grove.cfg["ring"],
                          "epoch": epoch or self.grove.epoch},
             "issued_at": ts(self.n), "chain": {"seq": es, "prev": ep if prev is None else prev},
             "body": body,
             "provenance": {"authored_by": "human", "gate": {"outcome": "approve", "consent": "per_item"}}}
        if sd:
            p["sd"] = {"alg": "sha-256"}
        self.n += 1
        return g.sign_packet(p, K.seed(signer))

    def add(self, signer, kind, body, expect="accept", note="", disclosures=None, **kw):
        p = self.packet(signer, kind, body, **kw)
        return self.add_packet(p, signer, expect, note, disclosures)

    def add_packet(self, p, signer, expect="accept", note="", disclosures=None):
        e = {"packet": p}
        if disclosures:
            e["disclosures"] = disclosures
        try:
            rec = self.grove.submit(e)
            got = "accept"
        except g.GPError as err:
            got, rec = err.code, None
        assert got == expect, (note, expect, got)
        out = {"signer": signer, "note": note, "expect": expect, "packet": p}
        if disclosures:
            out["disclosures"] = disclosures
        self.entries.append(out)
        if rec is not None:
            self.records.append({"packet": p, "intake": rec["intake"]})
        return p

    def checkpoint(self):
        self.checkpoints.append({"log_size": self.grove.log_size, "head": self.grove.head.hex(),
                                 "state_hash": self.grove.state_hash()})

    def scenario(self, name, description):
        return {"name": name, "description": description, "genesis": self.gen,
                **({"vault": self.vault0} if self.vault0 is not None else {}),
                "entries": self.entries,
                "expect": {"log_size": self.grove.log_size, "head": self.grove.head.hex(),
                           "state_hash": self.grove.state_hash(),
                           "registry": {k: {"member_id": v["member_id"], "roles": v["roles"],
                                            "until": v["until"], "reason": v["reason"]}
                                        for k, v in sorted(self.grove.registry.items())},
                           "tainted": sorted(self.grove.tainted)}}


def enroll(b, keeper, member, device, roles, note=""):
    return b.add(keeper, "key", {"op": "enroll", "member_id": member, "device_id": device,
                                 "key": K.key(device), "roles": roles,
                                 "effective_at": b.grove.log_size}, note=note or "enroll " + device)


def hand_intent(b, signer, sn, to, expect="accept", note=""):
    return b.add(signer, "intent", {"hand": "hand:directory.example.invalid", "op": "set_field",
                                    "target": {"entity": "device", "key": sn, "field": "location"},
                                    "expect": "room-101", "to": to}, expect=expect, note=note)


def approve(b, signer, intent_p, expect="accept", note="", outcome="approve"):
    return b.add(signer, "approval", {"intent": intent_p["id"], "outcome": outcome,
                                      "guards": [{"name": "approver-is-not-proposer", "pass": True}]},
                 expect=expect, note=note)


# --------------------------------------------------------------------------
# 12 role binding
# --------------------------------------------------------------------------
def v12():
    sc = []
    gen = genesis(KEEPERS)

    # 12.1 valid
    b = Builder(gen)
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"])
    enroll(b, "ash-laptop", "m-alder", "alder-desktop", ["approver"])
    enroll(b, "ash-laptop", "m-hazel", "hazel-laptop", ["approver", "steward"])
    it = hand_intent(b, "alder-laptop", "SN-0001", "room-204", note="steward proposes")
    approve(b, "hazel-laptop", it, note="different member approves")
    sc.append(b.scenario("12.1-keeper-enrolled-roles-valid",
                         "Keeper-enrolled roles; proposer and approver are distinct member_ids."))

    # 12.2 self-asserted role spoofing
    b = Builder(gen)
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"])
    enroll(b, "ash-laptop", "m-hazel", "hazel-laptop", ["approver", "steward"])
    enroll(b, "ash-laptop", "m-juniper", "juniper-desktop", ["approver"])
    hand_intent_p = b.packet("rogue-laptop", "intent",
                             {"hand": "hand:directory.example.invalid", "op": "set_field",
                              "target": {"entity": "device", "key": "SN-0002", "field": "location"}},
                             issuer_extra={"role": "steward"})
    b.add_packet(hand_intent_p, "rogue-laptop", "E_ROLE_UNENROLLED",
                 "unenrolled key self-asserts issuer.role=steward")
    b.add("rogue-laptop", "intent", {"hand": "hand:directory.example.invalid", "op": "set_field",
                                     "target": {"entity": "device", "key": "SN-0002", "field": "location"}},
          expect="E_ROLE_UNENROLLED", note="unenrolled key, no role claim")
    it = hand_intent(b, "alder-laptop", "SN-0002", "room-310", note="legit steward intent")
    b.add("alder-laptop", "approval", {"intent": it["id"], "outcome": "approve"},
          issuer_extra={"role": "approver"}, expect="E_ROLE_UNENROLLED",
          note="enrolled steward self-asserts issuer.role=approver")
    b.add("alder-laptop", "approval", {"intent": it["id"], "outcome": "approve"},
          expect="E_ROLE_UNENROLLED", note="steward-only device tries to approve")
    approve(b, "juniper-desktop", it, note="enrolled approver of another member")
    sc.append(b.scenario("12.2-self-asserted-role-spoofing",
                         "issuer.role is gone in Draft 0.2; claims are rejected, enrollment decides."))

    # 12.3 multi-device same-member SoD bypass
    b = Builder(gen)
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"])
    enroll(b, "ash-laptop", "m-alder", "alder-desktop", ["approver"])
    enroll(b, "ash-laptop", "m-hazel", "hazel-laptop", ["approver"])
    it = hand_intent(b, "alder-laptop", "SN-0003", "room-412", note="Laptop A (steward) proposes")
    approve(b, "alder-desktop", it, "E_SOD_SELF_APPROVE",
            "Desktop B of the same member_id tries to approve (R1)")
    approve(b, "hazel-laptop", it, note="a different member approves")
    sc.append(b.scenario("12.3-multi-device-sod-bypass",
                         "R1 compares member_id, not device key: Laptop A + Desktop B cannot self-approve."))

    # 12.4 R4 approver pool counts members, not devices
    b = Builder(gen)
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"])
    enroll(b, "ash-laptop", "m-juniper", "juniper-desktop", ["approver"])
    enroll(b, "ash-laptop", "m-juniper", "juniper-phone", ["approver"])
    hand_intent(b, "alder-laptop", "SN-0004", "room-101", "E_SOD_APPROVER_POOL",
                "two approver devices but one member (R4)")
    enroll(b, "ash-laptop", "m-hazel", "hazel-laptop", ["approver"])
    hand_intent(b, "alder-laptop", "SN-0004", "room-102", note="pool now has 2 members")
    sc.append(b.scenario("12.4-approver-pool-members",
                         "R4 counts distinct member_ids holding approver, not devices."))

    # 12.5 R2 receipt self-validation across devices
    b = Builder(gen)
    enroll(b, "ash-laptop", "m-elm", "elm-laptop", ["steward"])
    enroll(b, "ash-laptop", "m-elm", "elm-desktop", ["verifier"])
    enroll(b, "ash-laptop", "m-fir", "fir-laptop", ["verifier"])
    c = b.add("elm-laptop", "evidence", {"tier": "contract", "claim": "Every active device has an owner",
                                         "predicate": {"lang": "gp-pred-v1", "detector": "missing_record",
                                                       "params": {"entity": "device", "field": "owner",
                                                                  "where": {"status": "active"}}},
                                         "scope": "pack:inventory@3"}, note="contract")
    b.add("elm-desktop", "receipt", {"claim": c["id"], "verdict": "survived_validation", "by": []},
          expect="E_SOD_SELF_RECEIPT", note="same member validates own contract from other device (R2)")
    b.add("fir-laptop", "receipt", {"claim": c["id"], "verdict": "survived_validation", "by": []},
          note="different member validates")
    sc.append(b.scenario("12.5-receipt-self-validation",
                         "R2 compares member_id across devices."))

    # 12.6 revoked device key
    b = Builder(gen)
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["approver", "steward"])
    enroll(b, "ash-laptop", "m-alder", "alder-desktop", ["approver", "steward"])
    enroll(b, "ash-laptop", "m-hazel", "hazel-laptop", ["approver", "steward"])
    ia = hand_intent(b, "alder-laptop", "SN-0005", "room-201", note="historical intent (stays valid)")
    b.add("alder-laptop", "decision", {"question": "Adopt label format v2?", "options": {"a": "yes", "b": "no"},
                                       "chosen": "a", "decided_at": ts(30)},
          note="packet inside the later compromise window")
    b.add("ash-laptop", "key", {"op": "retire", "key": K.key("alder-laptop"), "reason": "key_compromise",
                                "effective_at": 4}, note="keeper retires Laptop A, compromise from index 4")
    hand_intent(b, "alder-laptop", "SN-0005", "room-202", "E_KEY_REVOKED", "revoked device key")
    approve(b, "hazel-laptop", ia, note="intent from before the window still approvable")
    ib = hand_intent(b, "alder-desktop", "SN-0006", "room-203", note="member's other device unaffected")
    approve(b, "hazel-laptop", ib)
    b.add("alder-desktop", "key", {"op": "retire", "key": K.key("alder-desktop"), "reason": "retired",
                                   "effective_at": b.grove.log_size + 2},
          note="member retires own device (self-retire needs no keeper)")
    b.add("alder-desktop", "decision", {"question": "Last packet before retirement takes effect",
                                        "options": {"a": "ok"}, "chosen": "a", "decided_at": ts(40)},
          note="still before effective_at")
    b.add("alder-desktop", "decision", {"question": "After retirement", "options": {"a": "x"},
                                        "chosen": "a", "decided_at": ts(41)},
          expect="E_KEY_REVOKED", note="retired from effective_at onward")
    sc.append(b.scenario("12.6-revoked-device-key",
                         "Retiring one device invalidates only that key, from its effective index."))

    # 12.7 keeper quorum (R3) and keeper-pool floor
    b = Builder(gen)
    b.add("ash-laptop", "key", {"op": "enroll", "member_id": "m-dogwood", "device_id": "dogwood-laptop",
                                "key": K.key("dogwood-laptop"), "roles": ["keeper"], "effective_at": 0},
          expect="E_SOD_KEEPER_QUORUM", note="single keeper cannot grant keeper")
    ik = b.add("ash-laptop", "intent", {"hand": "grove:config", "op": "enroll_keeper",
                                        "target": {"member_id": "m-dogwood", "device_id": "dogwood-laptop",
                                                   "key": K.key("dogwood-laptop"), "roles": ["keeper"]}},
               note="config intent")
    approve(b, "ash-laptop", ik, "E_SOD_SELF_APPROVE", "proposer cannot approve (R3)")
    approve(b, "birch-laptop", ik, note="keeper 1 of 2")
    approve(b, "birch-phone", ik, "E_SOD_DUPLICATE_MEMBER", "same member, second device, cannot count twice")
    approve(b, "cedar-laptop", ik, note="keeper 2 of 2: dogwood enrolled from next index")
    enroll(b, "dogwood-laptop", "m-hazel", "hazel-laptop", ["approver"], note="new keeper acts")
    b.add("ash-laptop", "key", {"op": "retire", "key": K.key("cedar-laptop"), "reason": "retired",
                                "effective_at": b.grove.log_size})
    b.add("ash-laptop", "key", {"op": "retire", "key": K.key("birch-laptop"), "reason": "retired",
                                "effective_at": b.grove.log_size})
    b.add("ash-laptop", "key", {"op": "retire", "key": K.key("dogwood-laptop"), "reason": "retired",
                                "effective_at": b.grove.log_size})
    b.add("ash-laptop", "key", {"op": "retire", "key": K.key("birch-phone"), "reason": "retired",
                                "effective_at": b.grove.log_size},
          expect="E_KEEPER_QUORUM", note="would leave 1 keeper member < keeper_quorum 2")
    sc.append(b.scenario("12.7-keeper-quorum",
                         "Keeper grants need 2 distinct keeper member_ids (R3); keeper pool floor holds."))

    # 12.8 enrollment rules, rotation
    b = Builder(gen)
    enroll(b, "ash-laptop", "m-hazel", "hazel-laptop", ["approver", "steward"])
    b.add("hazel-laptop", "key", {"op": "enroll", "member_id": "m-oak", "device_id": "oak-laptop",
                                  "key": K.key("oak-laptop"), "roles": ["approver"], "effective_at": 1},
          expect="E_ROLE_UNENROLLED", note="non-keeper cannot enroll")
    b.add("ash-laptop", "key", {"op": "enroll", "member_id": "m-oak", "device_id": "oak-laptop",
                                "key": K.key("hazel-laptop"), "roles": ["approver"], "effective_at": 1},
          expect="E_KEY_DUPLICATE", note="one key per device: key already bound")
    b.add("hazel-laptop", "key", {"op": "rotate", "key": K.key("hazel-laptop"),
                                  "new_key": K.key("hazel-laptop-2"), "effective_at": 2},
          note="device rotates its own key")
    b.add("hazel-laptop", "decision", {"question": "q", "options": {"a": "a"}, "chosen": "a",
                                       "decided_at": ts(50)}, expect="E_KEY_REVOKED", note="old key after rotation")
    b.add("hazel-laptop-2", "decision", {"question": "q", "options": {"a": "a"}, "chosen": "a",
                                         "decided_at": ts(50)}, note="new key, new export chain from seq 0")
    sc.append(b.scenario("12.8-enrollment-and-rotation", "Only Keepers enroll; rotation keeps member and roles."))

    # 12.9 genesis quorum checks
    gcases = []

    def gcase(name, gen_obj, expect, note):
        try:
            g.Grove(gen_obj, vault=vault())
            got = "accept"
        except g.GPError as e:
            got = e.code
        assert got == expect, (name, got)
        gcases.append({"name": name, "note": note, "genesis": gen_obj, "expect": expect})

    gcase("genesis-valid", gen, "accept", "3 keeper members, quorum 2, signed by 2 distinct members")
    gcase("genesis-quorum-1", genesis(KEEPERS, quorum=1), "E_GENESIS_QUORUM", "keeper_quorum must be >= 2")
    gcase("genesis-quorum-too-high", genesis(KEEPERS, quorum=4), "E_GENESIS_QUORUM",
          "4 > 3 distinct keeper members")
    gcase("genesis-quorum-liveness",
          genesis([("m-ash", "ash-laptop", ["keeper"]), ("m-birch", "birch-laptop", ["keeper"])], quorum=2),
          "E_GENESIS_QUORUM", "K1 liveness: 2 keeper members cannot satisfy distinct_keepers > quorum 2")
    gcase("genesis-one-member-two-devices",
          genesis([("m-birch", "birch-laptop", ["keeper"]), ("m-birch", "birch-phone", ["keeper"])]),
          "E_GENESIS_QUORUM", "two keeper devices of one member are one keeper")
    gcase("genesis-signed-by-one-member-twice", genesis(KEEPERS, signers=["birch-laptop", "birch-phone"]),
          "E_GENESIS_QUORUM", "two signatures, one member_id")
    gcase("genesis-unlisted-signer", genesis(KEEPERS, signers=["ash-laptop", "rogue-laptop"]),
          "E_GENESIS_SIG", "signer not a listed genesis keeper")
    t = json.loads(json.dumps(gen))
    t["config"]["name"] = "Tampered Grove (example.invalid)"
    gcase("genesis-tampered-after-signing", t, "E_GENESIS_SIG", "config changed after keepers signed")
    return {"suite": "grove-packet.v1.1 conformance delta", "file": "12-role-binding",
            "spec": "RFC-0001 Draft 0.2 sections 6, 7", "keys": K.labels, "scenarios": sc,
            "genesis_cases": gcases}


# --------------------------------------------------------------------------
# 13 match tags + epochs + erasure
# --------------------------------------------------------------------------
def field_ev(b, signer, sn, value, inline=False, disclose=True, note="", expect="accept", epoch=None):
    salt = hashlib.sha256(("salt/" + sn + "/" + str(b.n)).encode()).digest()[:16]
    disc = g.make_disclosure(salt, "value", value)
    dg = g.disclosure_digest(disc)
    decoys = [g.b64e(hashlib.sha256(("decoy/%s/%d/%d" % (sn, b.n, i)).encode()).digest()) for i in range(3)]
    body = {"tier": "field", "source": "hand:directory.example.invalid", "entity": "device", "key": sn,
            "field": "owner", "observed_at": ts(b.n), "source_version": "etag:" + sn.lower()}
    if inline:
        body["value"] = value
    body["_sd"] = sorted([dg] + decoys)
    b.add(signer, "evidence", body, expect=expect, note=note, sd=True,
          disclosures=[disc] if disclose else None, epoch=epoch)
    return dg


def v13():
    mk = VAULT_KEYS["ep-0001"]
    tags = []

    def tcase(name, key, path, value, note=""):
        try:
            frame = g.match_frame(path, value)
            out = {"tag": g.match_tag(key, path, value), "frame_hex": frame.hex()}
        except g.GPError as e:
            out = {"error": e.code}
        tags.append({"name": name, "note": note, "key": g.b64e(key), "path": path, "value": value, "expect": out})
        return out

    a = tcase("nul-a", mk, "/body/ab", "c", "string pair, part 1")
    bb = tcase("nul-b", mk, "/body/a", "bc", "string pair, part 2")
    c = tcase("nul-c", mk, "/body/a1", 2, "number pair, part 1")
    d = tcase("nul-d", mk, "/body/a", 12, "number pair, part 2")
    assert a["tag"] != bb["tag"] and c["tag"] != d["tag"]
    naive = lambda p, v: (p.encode() + g.jcs(v)).hex()  # noqa: E731
    assert naive("/body/a1", 2) == naive("/body/a", 12)  # the hazard NUL framing removes
    tcase("unicode-path", mk, "/body/caf\u00e9/\U0001F333", {"n": "x\u0085y"}, "NFC path, emoji, NEL in value")
    tcase("escaped-pointer", mk, "/body/a~1b/c~0d", True, "RFC 6901 escapes")
    tcase("path-with-nul", mk, "/body/a\u0000b", "x", "NUL in path would break framing")
    tcase("path-not-pointer", mk, "body/a", "x", "must be a JSON pointer")
    tcase("path-bad-escape", mk, "/body/a~2", "x", "invalid ~ escape")
    tcase("path-non-nfc", mk, "/body/cafe\u0301", "x", "pointer must be NFC")
    pairs = [{"a": "nul-a", "b": "nul-b", "naive_concat_equal": False, "tags_equal": False},
             {"a": "nul-c", "b": "nul-d", "naive_concat_equal": True, "tags_equal": False}]
    for pr in pairs:
        ca = next(x for x in tags if x["name"] == pr["a"])
        cb = next(x for x in tags if x["name"] == pr["b"])
        assert (naive(ca["path"], ca["value"]) == naive(cb["path"], cb["value"])) == pr["naive_concat_equal"]
    t1 = tcase("epoch-1", VAULT_KEYS["ep-0001"], "/body/value", "u-0193")
    t2 = tcase("epoch-2", VAULT_KEYS["ep-0002"], "/body/value", "u-0193")
    assert t1["tag"] != t2["tag"]
    commits = [{"epoch": e, "key": g.b64e(k), "commit": g.epoch_commit(e, k)} for e, k in sorted(VAULT_KEYS.items())]

    sc = []
    gen = genesis(KEEPERS)
    b = Builder(gen, vault())
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"])
    d1 = field_ev(b, "alder-laptop", "SN-0001", "u-0193", note="erasable owner, withheld, disclosed to intake")
    d2 = field_ev(b, "alder-laptop", "SN-0002", "u-0207")
    field_ev(b, "alder-laptop", "SN-0009", "u-0300", inline=True, expect="E_ERASABLE_INLINE",
             note="erasable field sent inline")
    field_ev(b, "alder-laptop", "SN-0009", "u-0300", disclose=False, expect="E_DISCLOSURE",
             note="withheld but no disclosure for intake")
    b.checkpoint()
    b.add("ash-laptop", "intent", {"hand": "grove:config", "op": "rotate_epoch",
                                   "target": {"epoch": "ep-0002", "pack": "pack:inventory@4",
                                              "commit": g.epoch_commit("ep-0002", VAULT_KEYS["ep-0002"]),
                                              "match_key": g.b64e(VAULT_KEYS["ep-0002"])}},
          expect="E_KEY_MATERIAL_IN_LOG", note="match keys live only in the vault, never in the log")
    ir = b.add("ash-laptop", "intent", {"hand": "grove:config", "op": "rotate_epoch",
                                        "target": {"epoch": "ep-0002", "pack": "pack:inventory@4",
                                                   "commit": g.epoch_commit("ep-0002", VAULT_KEYS["ep-0002"])}},
               note="rotate match key with pack version")
    approve(b, "birch-laptop", ir)
    approve(b, "cedar-laptop", ir, note="2nd keeper: epoch ep-0002 from next index; live values re-tagged")
    field_ev(b, "alder-laptop", "SN-0010", "u-0193", epoch="ep-0001", expect="E_EPOCH_MISMATCH",
             note="packet still bound to old epoch after rotation")
    d3 = field_ev(b, "alder-laptop", "SN-0003", "u-0193", note="same value in new epoch: tag equals re-tag of d1")
    assert b.grove.erasable[d3]["tag"] == b.grove.erasable[d1]["tag"]
    b.checkpoint()
    ie = b.add("alder-laptop", "intent", {"hand": "grove:vault", "op": "erase", "target": {"digests": [d1]}},
               note="erasure request")
    approve(b, "birch-phone", ie)
    approve(b, "ash-laptop", ie, note="2 keepers: data key destroyed")
    b.add("alder-laptop", "intent", {"hand": "grove:vault", "op": "erase", "target": {"digests": [d1]}},
          expect="E_ERASE_TARGET", note="already erased")
    b.checkpoint()
    s = b.scenario("13.1-two-epoch-erasure",
                   "Two pack epochs, re-tag on rotation, crypto-shred, replay parity after erasure.")
    s["expect"]["checkpoints"] = b.checkpoints
    s["expect"]["recorded_log"] = b.records
    s["expect"]["vault_after"] = {"match_keys": sorted(b.grove.vault["match_keys"]),
                                  "data": sorted(b.grove.vault["data"])}
    s["expect"]["equal_tags"] = [[d1, d3]]
    s["expect"]["erased"] = [d1]
    assert sorted(b.grove.vault["data"]) == sorted([d2, d3])
    # replay check in the generator itself
    rp = g.Grove(gen, mode="replay")
    for r in b.records:
        rp.submit(r)
    assert rp.state_hash() == b.grove.state_hash()
    sc.append(s)

    # 13.2 vault key does not match the logged commitment
    b = Builder(gen, vault())
    ir = b.add("ash-laptop", "intent", {"hand": "grove:config", "op": "rotate_epoch",
                                        "target": {"epoch": "ep-0002", "pack": "pack:inventory@4",
                                                   "commit": g.epoch_commit("ep-0002", b"\x01" * 32)}})
    approve(b, "birch-laptop", ir)
    approve(b, "cedar-laptop", ir, "E_EPOCH_KEY_MISMATCH", "vault key for ep-0002 does not match the commit")
    sc.append(b.scenario("13.2-epoch-key-mismatch", "Rotation cannot complete with a mismatched vault key."))
    gx = []
    for name, vk, exp in [("genesis-vault-ok", vault(), "accept"),
                          ("genesis-vault-wrong-key", {"match_keys": {"ep-0001": g.b64e(b"\x02" * 32)}, "data": {}},
                           "E_EPOCH_KEY_MISMATCH")]:
        try:
            g.Grove(gen, vault=vk)
            got = "accept"
        except g.GPError as e:
            got = e.code
        assert got == exp
        gx.append({"name": name, "vault": vk, "expect": exp})
    return {"suite": "grove-packet.v1.1 conformance delta", "file": "13-match-epoch",
            "spec": "RFC-0001 Draft 0.2 section 8", "keys": K.labels, "tag_cases": tags, "tag_pairs": pairs,
            "commits": commits, "genesis": gen, "genesis_vault_cases": gx, "scenarios": sc}


# --------------------------------------------------------------------------
# 14 CLI portability + wire strictness
# --------------------------------------------------------------------------
def dash_material():
    # match key whose base64url form starts with "-BM30"
    import base64
    tail = g.b64e(hashlib.sha256(b"gp-delta-v1.1/dash-key").digest())[:38]
    raw = base64.urlsafe_b64decode("-BM30" + tail + "=")
    mkey = g.b64e(raw)
    assert mkey.startswith("-BM30") and len(raw) == 32
    # Ed25519 seed and public key that both encode with a leading "-"
    i = 0
    while True:
        s = b"\xf8" + hashlib.sha256(b"gp-delta-v1.1/dash-seed/%d" % i).digest()[:31]
        pub = g.ed_public(s)
        if g.b64e(pub).startswith("-"):
            break
        i += 1
    assert g.b64e(s).startswith("-")
    return mkey, s, pub


_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _bad_tail(s):
    v = _ALPHA.index(s[-1])
    return s[:-1] + _ALPHA[v | 1]


def v14():
    mkey, seed, pub = dash_material()
    vgen = genesis(KEEPERS)
    grove = g.Grove(vgen, vault=vault())
    unsigned = {"gp": "grove-packet.v1", "kind": "decision", "issuer": {},
                "audience": {"grove": grove.grove, "ring": 1, "epoch": "ep-0001"},
                "issued_at": ts(1), "chain": {"seq": 0, "prev": None},
                "body": {"question": "Rename label \u201cAsset\u201d \u2192 \u201cDevice\u201d? \U0001F333",
                         "options": {"a": "yes\u2028(line sep)", "b": "no\u0085(NEL)", "c": "defer\u202e(rlo)"},
                         "chosen": "a", "decided_at": ts(1), "note": "caf\u00e9 \u00b7 \u65e5\u672c \u00b7 tab\there"},
                "provenance": {"authored_by": "human"}}
    signed = g.sign_packet(unsigned, seed)
    tampered = json.loads(json.dumps(signed))
    tampered["body"]["chosen"] = "b"
    u8 = lambda s: s.encode("utf-8")  # noqa: E731
    jcs_in = u8('{\r\n "\U0001F600": "emoji",\r\n "\ufb01": "ligature key",\r\n "a": "nel\u0085 ls\u2028 ps\u2029 del\u007f",'
                '\r\n "n": [1.0, -0, 1e-7, 0.1, 1.5e-6, 9007199254740991]\r\n}\r\n')
    cli = []

    def cc(name, argv, stdin, note=""):
        import io
        import contextlib
        sys.path.insert(0, os.path.join(HERE, "..", "python"))
        import gp_cli
        buf = io.BytesIO()

        class FakeOut:
            buffer = buf
        class FakeIn:
            buffer = io.BytesIO(stdin)
        so, si = sys.stdout, sys.stdin
        sys.stdout, sys.stdin = FakeOut, FakeIn
        try:
            code = gp_cli.main(argv)
        finally:
            sys.stdout, sys.stdin = so, si
        outb = buf.getvalue()
        assert b"\r" not in outb
        cli.append({"name": name, "note": note, "argv": argv, "stdin_hex": stdin.hex(),
                    "expect_exit": code, "expect_stdout_hex": outb.hex(),
                    "expect_stdout_utf8": outb.decode("utf-8")})

    cc("tag-dash-key", ["tag", "--key=" + mkey, "--path=/body/value"], b'"u-0193"',
       "match key starts with -BM30; must be passed as --key=VALUE")
    cc("tag-unicode-path", ["tag", "--key=" + mkey, "--path=/body/caf\u00e9/\U0001F333"], u8('{"n":"x\u0085y"}'))
    cc("tag-nul-path-escape", ["tag", "--key=" + mkey, "--path=/body/a~1b"], b"12")
    cc("sign-dash-seed", ["sign", "--seed=" + g.b64e(seed)], g.jcs(unsigned), "seed starts with '-'")
    cc("verify-dash-pub", ["verify", "--pub=" + g.b64e(pub)], g.jcs(signed), "public key starts with '-'")
    cc("verify-tampered", ["verify", "--pub=" + g.b64e(pub)], g.jcs(tampered))
    cc("verify-padded-pub", ["verify", "--pub=" + g.b64e(pub) + "="], g.jcs(signed), "padding is not canonical")
    cc("id", ["id"], g.jcs(signed))
    cc("jcs-unicode-crlf", ["jcs"], jcs_in, "CRLF input; emoji/ligature UTF-16 key order; NEL/LS/PS raw in JCS")
    cc("render-unicode", ["render"], g.jcs(signed), "NEL, U+2028, U+202E escaped; LF only")
    cc("jcs-non-nfc", ["jcs"], u8('{"k":"cafe\u0301"}'), "strings must be NFC")
    cc("jcs-big-int", ["jcs"], b'{"k":9007199254740992}')

    wire = []

    def wc(kind, name, inp, expect, note=""):
        wire.append({"kind": kind, "name": name, "input": inp, "expect": expect, "note": note})

    def chk_json(name, raw, note=""):
        try:
            out = {"jcs_hex": g.jcs(g.parse_json(raw)).hex()}
        except g.GPError as e:
            out = {"error": e.code}
        wc("json", name, {"hex": raw.hex()}, out, note)

    chk_json("max-safe-int", b"[9007199254740991,-9007199254740991]")
    chk_json("over-safe-int", b"[9007199254740992]")
    chk_json("integral-float-over-safe", b"[1e16]", "integral value beyond 2^53-1 in any spelling")
    chk_json("integral-float-ok", b"[1.0,1e2,-0.0]")
    chk_json("non-finite", b"[1e400]")
    chk_json("duplicate-key", b'{"a":1,"a":1}')
    chk_json("lone-surrogate", b'["\\udc00"]')
    chk_json("escaped-pair-ok", b'["\\ud83c\\udf33"]')
    chk_json("non-nfc-key", u8('{"cafe\u0301":1}'))
    chk_json("bom", b"\xef\xbb\xbf{}")
    chk_json("invalid-utf8", b'["\xc3\x28"]')
    chk_json("raw-control-char", b'["a\x01b"]')
    chk_json("leading-zero", b"[01]")
    chk_json("nan", b"[NaN]")
    chk_json("controls-escape", b'["\\u0000\\u001f' + u8("\u007f\u0085\u2028") + b'"]', "JCS escapes only < U+0020")

    for name, s in [("ok-32", g.b64e(pub)), ("padding", g.b64e(pub) + "="), ("std-alphabet-plus", "+" + g.b64e(pub)[1:]),
                    ("std-alphabet-slash", "/" + g.b64e(pub)[1:]), ("whitespace", g.b64e(pub)[:20] + " " + g.b64e(pub)[20:]),
                    ("non-canonical-tail", _bad_tail(g.b64e(pub))),
                    ("len-mod-4-is-1", "A" * 5), ("empty", "")]:
        try:
            out = {"hex": g.b64d(s).hex()}
        except g.GPError as e:
            out = {"error": e.code}
        wc("b64url", name, {"s": s}, out)

    for name, s in [("ok", "2026-12-12T15:04:00Z"), ("leap-second", "2026-12-31T23:59:60Z"),
                    ("offset", "2026-12-12T15:04:00+00:00"), ("lowercase-z", "2026-12-12T15:04:00z"),
                    ("fraction", "2026-12-12T15:04:00.5Z"), ("feb-29-nonleap", "2027-02-29T00:00:00Z"),
                    ("feb-29-leap", "2028-02-29T00:00:00Z"), ("year-zero", "0000-01-01T00:00:00Z"),
                    ("hour-24", "2026-12-12T24:00:00Z"), ("unicode-digit", "\u0662026-12-12T15:04:00Z")]:
        try:
            g.check_time(s)
            out = {"ok": True}
        except g.GPError as e:
            out = {"error": e.code}
        wc("time", name, {"s": s}, out)

    # Ed25519 raw-message vectors
    rfc_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    rfc_pub = g.ed_public(rfc_seed)
    rfc_sig = g.ed_sign(rfc_seed, b"")
    assert rfc_sig.hex().startswith("e5564300c360ac72")
    S = int.from_bytes(rfc_sig[32:], "little")
    mall = rfc_sig[:32] + int.to_bytes(S + g.L, 32, "little")
    ident = (1).to_bytes(32, "little")
    trivial = ident + bytes(32)
    ycan = (g.P + 1).to_bytes(32, "little")
    off = None
    for y in range(2, 1000):
        if g._recover_x(y, 0) is None:
            off = y.to_bytes(32, "little")
            break
    negzero = bytearray(ident)
    negzero[31] |= 0x80

    def ec(name, pk, msg, sig, note=""):
        try:
            g.ed_verify(pk, msg, sig)
            out = {"ok": True}
        except g.GPError as e:
            out = {"error": e.code}
        wc("ed25519", name, {"pub_hex": pk.hex(), "msg_hex": msg.hex(), "sig_hex": sig.hex()}, out, note)

    ec("rfc8032-test1", rfc_pub, b"", rfc_sig, "RFC 8032 section 7.1 TEST 1")
    ec("wrong-message", rfc_pub, b"x", rfc_sig)
    ec("malleable-s-plus-l", rfc_pub, b"", mall, "S >= L")
    ec("small-order-identity-key", ident, b"anything", trivial, "accepted by cofactorless verifiers without the check")
    ec("non-canonical-key-y-ge-p", ycan, b"", rfc_sig)
    ec("off-curve-key", off, b"", rfc_sig)
    ec("negative-zero-x-key", bytes(negzero), b"", rfc_sig)
    # a point of exact order 8: torsion component [L]Q of some curve point Q
    for y in range(2, 5000):
        x = g._recover_x(y, 0)
        if x is None:
            continue
        t = g._mul(g.L, (x, y, 1, x * y % g.P))
        if not g._is_ident(g._mul(4, t)):
            break
    t8 = g._enc(t)
    ec("small-order-8-key", t8, b"", rfc_sig, "order-8 torsion point")
    # packet-level wire checks
    pk = []

    def pc(name, pkt, note=""):
        try:
            g.check_schema(pkt)
            g.verify_packet_crypto(pkt)
            out = {"ok": True}
        except g.GPError as e:
            out = {"error": e.code}
        wc("packet", name, {"packet": pkt}, out, note)

    pc("valid", signed)
    x = json.loads(json.dumps(signed)); x["sig"]["alg"] = "ed25519"
    pc("sig-alg-lowercase", x, "sig.alg is outside the digest, so it is pinned to the exact string")
    x = json.loads(json.dumps(signed)); x["sig"]["alg"] = "Ed448"
    pc("sig-alg-other", x)
    x = json.loads(json.dumps(signed)); sg = g.b64d(x["sig"]["value"])
    x["sig"]["value"] = g.b64e(sg[:32] + int.to_bytes(int.from_bytes(sg[32:], "little") + g.L, 32, "little"))
    pc("sig-malleable", x)
    x = json.loads(json.dumps(signed)); x["sig"]["value"] = x["sig"]["value"] + "="
    pc("sig-padded", x)
    x = json.loads(json.dumps(signed)); x["issuer"]["role"] = "approver"
    pc("issuer-role-present", x, "self-asserted role")
    x = {k: v for k, v in signed.items() if k not in ("id", "sig")}
    x["issuer"] = {"key": g.key_str(ident)}
    x["id"] = g.packet_id(x)
    x["sig"] = {"alg": "Ed25519", "value": g.b64e(trivial)}
    pc("small-order-issuer-key", x)
    x = json.loads(json.dumps(signed)); x["issued_at"] = "2026-12-31T23:59:60Z"
    pc("leap-second-issued-at", x)
    x = json.loads(json.dumps(signed)); x["chain"]["seq"] = 1
    pc("id-mismatch", x, "content changed, id not recomputed")
    return {"suite": "grove-packet.v1.1 conformance delta", "file": "14-cli-portability",
            "spec": "RFC-0001 Draft 0.2 sections 4, 5, 9.3", "dash_match_key": mkey,
            "dash_seed_b64url": g.b64e(seed), "dash_pub_b64url": g.b64e(pub),
            "argv_rule": "Implementations MUST accept --flag=value. The two-token form '--flag -VALUE' is not "
                         "required to work and MUST NOT be used by tooling for base64url values.",
            "cli_cases": cli, "wire_cases": wire}


def dump(name, obj):
    path = os.path.join(VEC, name)
    with open(path, "wb") as f:
        f.write((json.dumps(obj, indent=1, ensure_ascii=True, sort_keys=False) + "\n").encode("ascii"))
    print("wrote", os.path.relpath(path, os.path.join(HERE, "..")))


if __name__ == "__main__":
    os.makedirs(VEC, exist_ok=True)
    dump("12-role-binding.json", v12())
    dump("13-match-epoch.json", v13())
    dump("14-cli-portability.json", v14())
