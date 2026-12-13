# SPDX-License-Identifier: Apache-2.0
"""Deterministically regenerate vectors/15..18 from the Python reference.

usage: python tools/gen_vectors_v12.py [--out=DIR] [--check]

Every expected outcome is asserted against the reference engine while the
vectors are built, so a vector cannot be written unless the reference
produces exactly the intended result. --check regenerates into memory and
fails unless the files on disk are byte-identical.
Synthetic data only (example.invalid, TEST-NET, tree-named members).
Standard library only.
"""
import copy
import hashlib
import io
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python"))
sys.path.insert(0, HERE)
import gp_v12 as g  # noqa: E402
import gp_v12_cli  # noqa: E402
import cavp_gcm256_subset  # noqa: E402

SUITE = "grove-packet.v1.2 conformance delta"
T0 = 1797087600  # 2026-12-12T15:00:00Z
DIR = "hand:directory.example.invalid"
SCAN = "hand:scanner.example.invalid"
HR = "hand:people.example.invalid"
BOOKS = "hand:books.example.invalid"


def ts(n):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(T0 + 60 * n))


def H(label):
    return hashlib.sha256(b"gp-delta-v1.2/" + label.encode("ascii")).digest()


class Keys:
    def __init__(self):
        self.labels = {}

    def seed(self, label):
        if label not in self.labels:
            s = H("seed/" + label)
            self.labels[label] = {"seed_hex": s.hex(), "key": g.key_str(g.ed_public(s))}
        return bytes.fromhex(self.labels[label]["seed_hex"])

    def key(self, label):
        self.seed(label)
        return self.labels[label]["key"]


KINDS = ["approval", "decision", "evidence", "intent", "key", "receipt", "revoke"]
MATCH = {"ep-0001": H("match/ep-0001"), "ep-0002": H("match/ep-0002")}
KEEPERS = [("m-ash", "ash-laptop", ["keeper"]), ("m-birch", "birch-laptop", ["keeper"]),
           ("m-birch", "birch-phone", ["keeper"]), ("m-cedar", "cedar-laptop", ["keeper"])]


def genesis(K, members, quorum=2, ring=1, name="Example Grove (example.invalid)"):
    cfg = {
        "gp_genesis": "grove-packet.v1", "name": name, "ring": ring, "created_at": ts(0), "kinds": KINDS,
        "members": [{"member_id": m, "device_id": d, "key": K.key(d), "roles": r} for (m, d, r) in members],
        "keeper_quorum": quorum,
        "epoch": {"id": "ep-0001", "pack": "pack:inventory@3", "commit": g.epoch_commit("ep-0001", MATCH["ep-0001"])},
        "erasable": ["device.owner"],
    }
    signers = [d for (m, d, r) in members if "keeper" in r and d != "birch-phone"][:2]
    return g.sign_genesis(cfg, [K.seed(s) for s in signers])


def plain_vault(keys=("ep-0001", "ep-0002")):
    return {"match_keys": {k: g.b64e(MATCH[k]) for k in keys}, "data": {}}


def aead_vault(keys=("ep-0001", "ep-0002")):
    return {"match_keys": {k: g.b64e(MATCH[k]) for k in keys}, "drbg": g.b64e(H("drbg/vault-17")),
            "drbg_counter": 0, "data_keys": {}, "records": {}}


def outcome(fn):
    try:
        r = fn()
        if isinstance(r, dict) and "fork" in r.get("intake", {}):
            return "quarantine", None
        return "accept", None
    except g.GPError as e:
        return e.code, e.ack


class Builder:
    def __init__(self, K, gen, vlt):
        self.K = K
        self.gen = gen
        self.vault0 = copy.deepcopy(vlt)
        self.grove = g.Grove(gen, vault=vlt)
        self.entries = []
        self.n = 1
        self.records = []
        self.checkpoints = []
        self.next_seq = {}

    def packet(self, signer, kind, body, epoch=None, seq=None, prev=None, sd=False):
        key = self.K.key(signer)
        last = self.grove.chains.get(key)
        ep = None if last is None else last[1]
        if seq is None:
            es = self.next_seq.get(key, 0 if last is None else last[0] + 1)
            self.next_seq[key] = es + 1
        else:
            es = seq
            if es >= self.next_seq.get(key, 0):
                self.next_seq[key] = es + 1
        p = {"gp": "grove-packet.v1", "kind": kind, "issuer": {},
             "audience": {"grove": self.grove.grove, "ring": self.grove.cfg["ring"],
                          "epoch": epoch or self.grove.epoch},
             "issued_at": ts(self.n), "chain": {"seq": es, "prev": ep if prev is None else prev},
             "body": body,
             "provenance": {"authored_by": "human", "gate": {"outcome": "approve", "consent": "per_item"}}}
        if sd:
            p["sd"] = {"alg": "sha-256"}
        self.n += 1
        return g.sign_packet(p, self.K.seed(signer))

    def add(self, signer, kind, body, expect="accept", note="", disclosures=None, **kw):
        p = self.packet(signer, kind, body, **kw)
        return self.add_packet(p, signer, expect, note, disclosures)

    def add_packet(self, p, signer, expect="accept", note="", disclosures=None, ack=None, resign=True):
        e = {"packet": p}
        if disclosures:
            e["disclosures"] = disclosures
        res = {}

        def go():
            res["rec"] = self.grove.submit(e)
            return res["rec"]
        got, got_ack = outcome(go)
        assert got == expect, (note, expect, got)
        assert got_ack == ack, (note, ack, got_ack)
        out = {"signer": signer, "note": note, "expect": expect, "packet": p}
        if not resign:
            out["resign"] = False  # signature intentionally not the deterministic one
        else:
            assert g.jcs(g.sign_packet(p, self.K.seed(signer))) == g.jcs(p), note
        if ack is not None:
            out["expect_ack"] = ack
        if disclosures:
            out["disclosures"] = disclosures
        self.entries.append(out)
        if "rec" in res:
            self.records.append({"packet": p, "intake": res["rec"]["intake"]})
        return p

    def checkpoint(self):
        self.checkpoints.append({"log_size": self.grove.log_size, "head": self.grove.head.hex(),
                                 "state_hash": self.grove.state_hash()})

    def scenario(self, name, description):
        gr = self.grove
        s = {"name": name, "description": description, "genesis": self.gen, "vault": self.vault0,
             "entries": self.entries,
             "expect": {"log_size": gr.log_size, "head": gr.head.hex(), "state_hash": gr.state_hash(),
                        "registry": {k: {"member_id": v["member_id"], "roles": v["roles"], "until": v["until"],
                                         "reason": v["reason"]} for k, v in sorted(gr.registry.items())},
                        "tainted": sorted(gr.tainted), "quarantine": gr.quarantine,
                        "checkpoints": self.checkpoints, "recorded_log": self.records}}
        rp = g.Grove(self.gen, mode="replay")
        for r in self.records:
            rp.submit(r)
        assert rp.state_hash() == gr.state_hash(), name
        return s


def enroll(b, keeper, member, device, roles, note="", key_label=None):
    return b.add(keeper, "key", {"op": "enroll", "member_id": member, "device_id": device,
                                 "key": b.K.key(key_label or device), "roles": roles,
                                 "effective_at": b.grove.log_size}, note=note or "enroll " + device)


def decision(b, signer, q, expect="accept", note="", **kw):
    return b.add(signer, "decision", {"question": q, "options": {"a": "yes", "b": "no"}, "chosen": "a",
                                      "decided_at": ts(b.n)}, expect=expect, note=note, **kw)


def approve(b, signer, intent_p, expect="accept", note=""):
    return b.add(signer, "approval", {"intent": intent_p["id"], "outcome": "approve",
                                      "guards": [{"name": "approver-is-not-proposer", "pass": True}]},
                 expect=expect, note=note)


def alt_signature(p, seed, label):
    """Second valid Ed25519 signature over the same digest (different nonce r)."""
    a_h = hashlib.sha512(seed).digest()
    a = int.from_bytes(a_h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    A = g.ed_public(seed)
    msg = g.PREFIX_SIG + g.packet_digest(p)
    r = int.from_bytes(hashlib.sha512(H("alt-r/" + label)).digest(), "little") % g.L
    R = g._enc(g._mul(r, g.G))
    k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % g.L
    sig = R + int.to_bytes((r + k * a) % g.L, 32, "little")
    g.ed_verify(A, msg, sig)
    q = copy.deepcopy(p)
    q["sig"]["value"] = g.b64e(sig)
    assert q["sig"]["value"] != p["sig"]["value"]
    return q


def run_cli(argv, stdin):
    buf = io.BytesIO()

    class FakeOut:
        buffer = buf

    class FakeErr:
        buffer = io.BytesIO()

    class FakeIn:
        buffer = io.BytesIO(stdin)
    so, si, se = sys.stdout, sys.stdin, sys.stderr
    sys.stdout, sys.stdin, sys.stderr = FakeOut, FakeIn, FakeErr
    try:
        code = gp_v12_cli.main(argv)
    finally:
        sys.stdout, sys.stdin, sys.stderr = so, si, se
    o = buf.getvalue()
    assert b"\r" not in o
    return code, o


def cli_case(lst, name, argv, stdin, note=""):
    code, o = run_cli(argv, stdin)
    lst.append({"name": name, "note": note, "argv": argv, "stdin_hex": stdin.hex(), "expect_exit": code,
                "expect_stdout_hex": o.hex()})
    return code, o


def dash_bytes(label, n):
    i = 0
    while True:
        b = hashlib.sha256(H(label) + i.to_bytes(4, "big")).digest()[:n]
        if g.b64e(b).startswith("-"):
            return b
        i += 1


def header(fname, spec):
    return {"suite": SUITE, "file": fname, "spec": spec, "license": "CC0-1.0",
            "note": "Synthetic test material only. Seeds and keys are public; never reuse them."}


# --------------------------------------------------------------------------
# 15 fork quarantine and identical-resend acks
# --------------------------------------------------------------------------
def v15():
    K = Keys()
    gen = genesis(K, KEEPERS)
    sc = []

    # 15.1 identical resend
    b = Builder(K, gen, plain_vault())
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"])
    a0 = decision(b, "alder-laptop", "Adopt label format v2?", note="seq 0")
    b.add_packet(a0, "alder-laptop", "E_CHAIN", "identical resend: nothing appended, original ack returned",
                 ack={"log_index": b.grove.ids.index(a0["id"]), "packet": a0["id"]})
    a1 = decision(b, "alder-laptop", "Move rack 4?", note="seq 1")
    b.add_packet(a0, "alder-laptop", "E_CHAIN", "late identical resend of seq 0 is still an ack, not a fork",
                 ack={"log_index": 1, "packet": a0["id"]})
    b.add_packet(alt_signature(a1, K.seed("alder-laptop"), "15.1"), "alder-laptop", "E_CHAIN",
                 "same id, second valid signature: duplicate, not a resend and not a fork", resign=False)
    decision(b, "alder-laptop", "Order cable ties?", note="chain continues at seq 2")
    b.checkpoint()
    sc.append(b.scenario("15.1-identical-resend-ack",
                         "Byte-identical resends are idempotent: no append, the original ack, no quarantine."))

    # 15.2 fork, quarantine, 2-keeper clearance
    b = Builder(K, gen, plain_vault())
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"])
    enroll(b, "ash-laptop", "m-alder", "alder-desktop", ["approver", "steward"])
    enroll(b, "ash-laptop", "m-hazel", "hazel-laptop", ["approver"])
    a0 = decision(b, "alder-laptop", "Replace switch in closet 2?", note="seq 0")
    a1 = decision(b, "alder-laptop", "Label format v2?", note="seq 1")
    forged = b.packet("alder-laptop", "decision", {"question": "Label format v3?", "options": {"a": "yes"},
                                                   "chosen": "a", "decided_at": ts(b.n)}, seq=1, prev=a0["id"])
    forged["body"]["chosen"] = "b"
    forged["id"] = g.packet_id(forged)  # id fixed up, signature now stale
    b.add_packet(forged, "alder-laptop", "E_SIG", "seq 1 again but not validly signed: no fork evidence",
                 resign=False)
    b.add_packet(b.packet("alder-laptop", "decision", {"question": "Label format v3?", "options": {"a": "yes"},
                                                       "chosen": "a", "decided_at": ts(b.n)},
                          seq=1, prev=a0["id"], epoch="ep-0002"),
                 "alder-laptop", "E_EPOCH_MISMATCH", "fork candidate for another epoch is rejected first")
    b1 = b.packet("alder-laptop", "decision", {"question": "Label format v3?", "options": {"a": "yes"},
                                               "chosen": "a", "decided_at": ts(b.n)}, seq=1, prev=a0["id"])
    b.add_packet(b1, "alder-laptop", "quarantine", "same key, same seq 1, different id: fork recorded, key quarantined")
    fork_index = b.grove.log_size - 1
    b.checkpoint()
    decision(b, "alder-laptop", "Anything", "E_KEY_QUARANTINED", "quarantined key cannot add packets", seq=2,
             prev=a1["id"])
    b.add_packet(a0, "alder-laptop", "E_CHAIN", "an identical resend is still acked while quarantined",
                 ack={"log_index": b.grove.ids.index(a0["id"]), "packet": a0["id"]})
    b.add_packet(b1, "alder-laptop", "E_CHAIN", "resending the fork evidence is acked, not a second fork",
                 ack={"log_index": fork_index, "packet": b1["id"]})
    b.add("alder-laptop", "key", {"op": "rotate", "key": K.key("alder-laptop"), "new_key": K.key("alder-laptop-2"),
                                  "effective_at": b.grove.log_size}, seq=2, prev=a1["id"],
          expect="E_QUARANTINE_SURVIVES_ROTATE", note="Q8: a quarantined key cannot rotate itself out")
    b.add("ash-laptop", "key", {"op": "rotate", "key": K.key("alder-laptop"), "new_key": K.key("alder-laptop-2"),
                                "effective_at": b.grove.log_size},
          expect="E_QUARANTINE_SURVIVES_ROTATE", note="a single keeper cannot rotate it out either")
    b.add("ash-laptop", "key", {"op": "retire", "key": K.key("alder-laptop"), "reason": "retired",
                                "effective_at": b.grove.log_size},
          expect="E_SOD_KEEPER_QUORUM", note="single-keeper clearance rejected")
    b.add("alder-desktop", "key", {"op": "retire", "key": K.key("alder-laptop"), "reason": "key_compromise",
                                   "effective_at": 4},
          expect="E_SOD_KEEPER_QUORUM", note="the member's own other device cannot clear it")
    decision(b, "alder-desktop", "Member's other device keeps working", note="only the forked device is quarantined")
    ic = b.add("ash-laptop", "intent", {"hand": "grove:config", "op": "clear_quarantine",
                                        "target": {"key": K.key("alder-laptop")}}, note="clearance intent")
    b.add("ash-laptop", "intent", {"hand": "grove:config", "op": "clear_quarantine",
                                   "target": {"key": K.key("hazel-laptop")}}, expect="E_REF",
          note="no open quarantine for that key")
    approve(b, "ash-laptop", ic, "E_SOD_SELF_APPROVE", "proposer cannot approve (R3)")
    approve(b, "birch-laptop", ic, note="keeper 1 of 2")
    approve(b, "birch-phone", ic, "E_SOD_DUPLICATE_MEMBER", "same keeper member from a second device")
    decision(b, "alder-laptop", "Still quarantined", "E_KEY_QUARANTINED", "one approval does not clear",
             seq=2, prev=a1["id"])
    b.checkpoint()
    approve(b, "cedar-laptop", ic, note="keeper 2 of 2: quarantine cleared, forked key permanently retired")
    b.checkpoint()
    decision(b, "alder-laptop", "After clearance", "E_KEY_REVOKED", "forked key is retired for good",
             seq=2, prev=a1["id"])
    b.add("alder-laptop", "key", {"op": "rotate", "key": K.key("alder-laptop"), "new_key": K.key("alder-laptop-2"),
                                  "effective_at": b.grove.log_size}, seq=2, prev=a1["id"],
          expect="E_KEY_REVOKED", note="and cannot rotate afterwards")
    b.add("ash-laptop", "intent", {"hand": "grove:config", "op": "clear_quarantine",
                                   "target": {"key": K.key("alder-laptop")}}, expect="E_REF",
          note="already cleared")
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"], note="keeper enrolls a fresh key for the device",
           key_label="alder-laptop-new")
    decision(b, "alder-laptop-new", "Fresh key, fresh chain", note="new export chain from seq 0")
    b.checkpoint()
    s = b.scenario("15.2-fork-quarantine-clearance",
                   "Fork detection, quarantine that survives rotation attempts, 2-keeper clearance, permanent retirement.")
    s["fork_proof"] = {"key": K.key("alder-laptop"), "seq": 1, "packets": [a1, b1]}
    s["expect"]["fork_proof_ids"] = sorted([a1["id"], b1["id"]])
    sc.append(s)
    fork_a1, fork_b1, fork_a0 = a1, b1, a0

    # 15.3 a pending self-rotation does not escape quarantine
    b = Builder(K, gen, plain_vault())
    enroll(b, "ash-laptop", "m-hazel", "hazel-laptop", ["approver", "steward"])
    h0 = decision(b, "hazel-laptop", "Rename VLAN 30?", note="seq 0")
    b.add("hazel-laptop", "key", {"op": "rotate", "key": K.key("hazel-laptop"), "new_key": K.key("hazel-laptop-2"),
                                  "effective_at": b.grove.log_size + 3}, note="self-rotation scheduled 3 entries ahead")
    b.add_packet(b.packet("hazel-laptop", "decision", {"question": "Rename VLAN 31?", "options": {"a": "yes"},
                                                        "chosen": "a", "decided_at": ts(b.n)},
                          seq=1, prev=h0["id"]),
                 "hazel-laptop", "quarantine", "fork at seq 1 while the rotation is pending")
    enroll(b, "ash-laptop", "m-juniper", "juniper-laptop", ["approver"], note="log advances past effective_at")
    decision(b, "hazel-laptop-2", "Successor key", "E_KEY_QUARANTINED",
             "Q8: quarantine survives self-rotation; the successor key inherits it")
    ic = b.add("birch-laptop", "intent", {"hand": "grove:config", "op": "clear_quarantine",
                                          "target": {"key": K.key("hazel-laptop")}})
    approve(b, "ash-laptop", ic)
    approve(b, "cedar-laptop", ic, note="cleared: forked key and its successor both retired")
    decision(b, "hazel-laptop-2", "Successor after clearance", "E_KEY_REVOKED", "successor retired too")
    b.checkpoint()
    sc.append(b.scenario("15.3-quarantine-survives-pending-rotation",
                         "A fork while a self-rotation is pending quarantines the old and the new key."))

    # 15.4 replica order independence: both arrival orders quarantine the same key and pair
    reps = []
    for name, order in (("15.4a-replica-a-first", (fork_a1, fork_b1)), ("15.4b-replica-b-first", (fork_b1, fork_a1))):
        b = Builder(K, gen, plain_vault())
        enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"])
        enroll(b, "ash-laptop", "m-alder", "alder-desktop", ["approver", "steward"])
        enroll(b, "ash-laptop", "m-hazel", "hazel-laptop", ["approver"])
        b.add_packet(fork_a0, "alder-laptop", note="seq 0")
        b.add_packet(order[0], "alder-laptop", note="first of the pair at seq 1")
        b.add_packet(order[1], "alder-laptop", "quarantine", "second of the pair: fork")
        b.checkpoint()
        reps.append(b.grove.quarantine)
        sc.append(b.scenario(name, "Replica that sees the fork pair in one arrival order."))
    assert reps[0] == reps[1]

    # fork proofs: self-certifying, checkable offline by anyone
    proofs = []

    def fp(name, proof, note=""):
        try:
            out = {"ids": g.verify_fork_proof(proof)}
        except g.GPError as e:
            out = {"error": e.code}
        proofs.append({"name": name, "note": note, "proof": proof, "expect": out})

    fp("valid", {"key": K.key("alder-laptop"), "seq": 1, "packets": [fork_a1, fork_b1]})
    fp("same-packet-twice", {"key": K.key("alder-laptop"), "seq": 1, "packets": [fork_a1, fork_a1]},
       "a resend is not a fork")
    fp("different-seq", {"key": K.key("alder-laptop"), "seq": 1, "packets": [fork_a0, fork_b1]})
    t = copy.deepcopy(fork_b1)
    t["body"]["chosen"] = "b"
    t["id"] = g.packet_id(t)
    fp("tampered-packet", {"key": K.key("alder-laptop"), "seq": 1, "packets": [fork_a1, t]})
    fp("claimed-key-mismatch", {"key": K.key("hazel-laptop"), "seq": 1, "packets": [fork_a1, fork_b1]})
    out = header("15-fork-quarantine", "RFC-0001 Draft 0.2 sections 4.8, 4.9, 6.4-6.5, 13.4 Q8")
    out.update({"keys": K.labels, "scenarios": sc, "fork_proofs": proofs,
                "replica_pairs": [{"a": "15.4a-replica-a-first", "b": "15.4b-replica-b-first",
                                   "same_quarantine": True}]})
    return out


# --------------------------------------------------------------------------
# 16 gp-pred-v1 detectors and evidence tiers
# --------------------------------------------------------------------------
def tag(v):
    return g.match_tag(MATCH["ep-0001"], "/body/value", v)


def obs(rows):
    out = []
    for i, (key, field, source, val) in enumerate(rows):
        o = {"entity": "device", "key": key, "field": field, "source": source, "log_index": 10 + i}
        if field == "owner":
            o["tag"] = tag(val)
        else:
            o["value"] = val
        out.append(o)
    return out


def pack():
    return {"entities": {"device": {"closed_world": True,
                                    "keys": ["SN-0001", "SN-0002", "SN-0003", "SN-0004", "SN-0005", "SN-0006"]},
                         "site": {"closed_world": False}},
            "authority": {"device.location": [DIR, SCAN], "device.owner": [DIR, HR], "device.status": [DIR, SCAN]},
            "erasable": ["device.owner"]}


C_HOLD = "gp1:sha256:" + H("contract/holding").hex()
C_FALSE = "gp1:sha256:" + H("contract/falsified").hex()


def tables_dirty():
    rows = [
        ("SN-0001", "status", DIR, "active"), ("SN-0001", "location", DIR, "room-101"),
        ("SN-0001", "location", SCAN, "room-204"), ("SN-0001", "owner", DIR, "u-0193"),
        ("SN-0001", "owner", HR, "u-0193"), ("SN-0001", "serial", DIR, "S-AAA1"),
        ("SN-0001", "asset_no", DIR, 1), ("SN-0001", "site", DIR, "site-a"),
        ("SN-0001", "cost", DIR, "100.10"), ("SN-0001", "cost", BOOKS, "100.10"),
        ("SN-0001", "purchased_at", DIR, "2026-01-05T09:00:00Z"), ("SN-0001", "deployed_at", DIR, "2026-01-04T09:00:00Z"),
        ("SN-0001", "label", DIR, "-BM30Ww0ZrJxZSiduwW67MB7Hse3T6amf3EHldpzEIo"),
        ("SN-0002", "status", DIR, "active"), ("SN-0002", "location", DIR, "room-310"),
        ("SN-0002", "location", SCAN, "room-310"), ("SN-0002", "owner", DIR, "u-0207"),
        ("SN-0002", "owner", HR, "u-0999"), ("SN-0002", "serial", DIR, "S-AAA1"),
        ("SN-0002", "asset_no", DIR, 2), ("SN-0002", "site", DIR, "site-a"),
        ("SN-0002", "cost", DIR, "0.1"), ("SN-0002", "cost", BOOKS, "0.3"),
        ("SN-0002", "purchased_at", DIR, "2026-02-30T00:00:00Z"), ("SN-0002", "label", DIR, "a+b"),
        ("SN-0003", "status", DIR, "active"), ("SN-0003", "location", SCAN, "room-412"),
        ("SN-0003", "serial", DIR, "S-AAA3"), ("SN-0003", "asset_no", DIR, 5), ("SN-0003", "site", DIR, "site-a"),
        ("SN-0003", "cost", DIR, "0.2"),
        ("SN-0004", "status", DIR, "retired"), ("SN-0004", "status", SCAN, "active"),
        ("SN-0004", "owner", DIR, "u-0193"), ("SN-0004", "serial", DIR, "S-AAA4"),
        ("SN-0004", "asset_no", DIR, 6), ("SN-0004", "site", DIR, "site-a"),
        ("SN-0005", "status", DIR, "lost"), ("SN-0005", "serial", DIR, "s aaa5 caf\u00e9"),
        ("SN-0005", "asset_no", DIR, "7"), ("SN-0005", "site", DIR, "site-b"),
        ("SN-0005", "cost", DIR, "50"), ("SN-0005", "cost", BOOKS, "49.999999999999999999"),
        ("SN-0005", "location", DIR, "room-101"), ("SN-0005", "location", SCAN, "room-101"),
        ("SN-0006", "asset_no", DIR, 9), ("SN-0006", "site", DIR, "site-b"),
        ("SN-0006", "status", DIR, "active"), ("SN-0006", "status", DIR, "retired"),
        ("SN-0007", "status", DIR, "active"), ("SN-0007", "cost", DIR, "abc"), ("SN-0007", "site", DIR, "site-b"),
    ]
    return {"pack": pack(), "observations": obs(rows), "claims": {C_HOLD: "holding", C_FALSE: "falsified"}}


def tables_clean():
    rows = [
        ("SN-0001", "status", DIR, "active"), ("SN-0001", "location", DIR, "room-101"),
        ("SN-0001", "location", SCAN, "room-101"), ("SN-0001", "owner", DIR, "u-0193"),
        ("SN-0001", "owner", HR, "u-0193"), ("SN-0001", "serial", DIR, "S-AAA1"), ("SN-0001", "asset_no", DIR, 1),
        ("SN-0001", "site", DIR, "site-a"), ("SN-0001", "cost", DIR, "0.1"), ("SN-0001", "cost", BOOKS, "0.1"),
        ("SN-0001", "purchased_at", DIR, "2026-01-04T09:00:00Z"), ("SN-0001", "deployed_at", DIR, "2026-01-05T09:00:00Z"),
        ("SN-0002", "status", DIR, "active"), ("SN-0002", "location", DIR, "room-310"),
        ("SN-0002", "owner", DIR, "u-0207"), ("SN-0002", "serial", DIR, "S-AAA2"), ("SN-0002", "asset_no", DIR, 2),
        ("SN-0002", "site", DIR, "site-a"), ("SN-0002", "cost", DIR, "0.2"), ("SN-0002", "cost", BOOKS, "0.2"),
        ("SN-0003", "status", DIR, "retired"), ("SN-0003", "location", DIR, "store"), ("SN-0003", "asset_no", DIR, 3),
        ("SN-0003", "serial", DIR, "S-AAA3"), ("SN-0003", "site", DIR, "site-a"),
    ]
    return {"pack": {**pack(), "entities": {"device": {"closed_world": True, "keys": ["SN-0001", "SN-0002", "SN-0003"]},
                                            "site": {"closed_world": False}}},
            "observations": obs(rows), "claims": {C_HOLD: "holding", C_FALSE: "falsified"}}


def tables_open():
    return {"pack": {"entities": {"site": {"closed_world": False}}, "authority": {}, "erasable": []},
            "observations": [{"entity": "site", "key": "site-a", "field": "address", "source": DIR,
                              "value": "192.0.2.10", "log_index": 1},
                             {"entity": "site", "key": "site-a", "field": "address", "source": SCAN,
                              "value": "192.0.2.10", "log_index": 2}],
            "claims": {}}


def tables_order():
    """Findings whose key order, UTF-16 order and JCS-byte order disagree."""
    k1, k2 = "SN-\ufb01", "SN-\U0001F333"  # UTF-16 puts the emoji first; JCS bytes put U+FB01 first
    rows = [("SN-0001", "location", DIR, "room-9"), ("SN-0001", "location", SCAN, "room-x"),
            ("SN-0002", "location", DIR, "room-1"), ("SN-0002", "location", SCAN, "room-y"),
            (k2, "serial", DIR, "S-DUP"), (k1, "serial", DIR, "S-DUP"), ("SN-0003", "serial", DIR, "S-DUP")]
    return {"pack": {"entities": {"device": {"closed_world": True, "keys": [k2, k1, "SN-0001", "SN-0002", "SN-0003"]}},
                     "authority": {"device.location": [DIR, SCAN]}, "erasable": []},
            "observations": obs(rows), "claims": {}}


def P(det, params, mf=None):
    p = {"lang": "gp-pred-v1", "detector": det, "params": params}
    if mf is not None:
        p["max_findings"] = mf
    return p


def v16():
    tabs = {"dirty": tables_dirty(), "clean": tables_clean(), "open": tables_open(), "order": tables_order()}
    cases = []

    def pc(name, t, pred, note="", expect_code=None):
        try:
            out = g.eval_predicate(pred, tabs[t])
        except g.GPError as e:
            out = {"error": e.code}
        if expect_code is not None:
            assert out == {"error": expect_code}, (name, out)
        else:
            assert "error" not in out, (name, out)
        cases.append({"name": name, "note": note, "tables": t, "predicate": pred, "expect": out})
        return out

    act = {"status": "active"}
    # positive (findings) on dirty, negative (none) on clean, for each of the 10 detectors
    o = pc("value_mismatch/pos", "dirty", P("value_mismatch", {"entity": "device", "field": "location",
                                                                "sources": [DIR, SCAN], "where": act}))
    assert o["count"] == 1
    pc("value_mismatch/neg", "clean", P("value_mismatch", {"entity": "device", "field": "location",
                                                            "sources": [DIR, SCAN], "where": act}))
    o = pc("value_mismatch/erasable-tags", "dirty", P("value_mismatch", {"entity": "device", "field": "owner",
                                                                          "sources": [DIR, HR]}),
           "erasable field compared by match tag only")
    assert o["count"] == 1
    o = pc("ledger_gap/pos", "dirty", P("ledger_gap", {"entity": "device", "field": "asset_no", "partition": "site"}),
           "site-a has 1,2,5,6: one range finding 3..4, count 2; non-integer '7' ignored")
    assert o["count"] == 2
    pc("ledger_gap/neg", "clean", P("ledger_gap", {"entity": "device", "field": "asset_no"}))
    o = pc("status_conflict/pos", "dirty", P("status_conflict", {"entity": "device", "field": "status",
                                                                  "source_a": DIR, "source_b": SCAN,
                                                                  "conflicts": [["retired", "active"], ["lost", "active"]]}))
    assert o["count"] == 1
    pc("status_conflict/neg", "clean", P("status_conflict", {"entity": "device", "field": "status",
                                                              "source_a": DIR, "source_b": SCAN,
                                                              "conflicts": [["retired", "active"]]}))
    o = pc("duplicate_serial/pos", "dirty", P("duplicate_serial", {"entity": "device", "field": "serial"}))
    assert o["count"] == 1
    pc("duplicate_serial/neg", "clean", P("duplicate_serial", {"entity": "device", "field": "serial"}))
    o = pc("duplicate_serial/erasable-tags", "dirty", P("duplicate_serial", {"entity": "device", "field": "owner"}),
           "two devices share one owner tag; plaintext never needed")
    assert o["count"] == 1
    o = pc("missing_record/pos", "dirty", P("missing_record", {"entity": "device", "field": "owner", "where": act}),
           "closed world: SN-0003 and the observed-but-undeclared SN-0007 (both active) have no owner")
    assert o["count"] == 2
    pc("missing_record/neg", "clean", P("missing_record", {"entity": "device", "field": "serial"}))
    o = pc("missing_record/closed-world-unobserved", "dirty", P("missing_record", {"entity": "device", "field": "location"}),
           "declared keys with no observations at all are findings in a closed world")
    assert o["count"] >= 2
    o = pc("aggregate_variance/pos", "dirty", P("aggregate_variance", {"entity": "device", "field": "cost",
                                                                        "group_by": "site", "source_a": DIR,
                                                                        "source_b": BOOKS, "tolerance": "0"}),
           "site-b: 50 vs 49.999999999999999999 differs by exactly 1e-18; site-a 0.1+0.2+100.10 = 100.40 exactly "
           "(float sums would disagree); 'abc' is not a decimal and is skipped")
    assert o["count"] == 1 and o["findings"][0]["diff"] == "0.000000000000000001"
    pc("aggregate_variance/neg", "clean", P("aggregate_variance", {"entity": "device", "field": "cost",
                                                                    "source_a": DIR, "source_b": BOOKS,
                                                                    "tolerance": "0"}))
    o = pc("aggregate_variance/expected", "dirty", P("aggregate_variance", {"entity": "device", "field": "cost",
                                                                             "group_by": "site", "source_a": DIR,
                                                                             "expected": "100.4", "tolerance": "0.01"}),
           "site-a sum 100.4 is within tolerance; site-b sum 50 is not")
    assert o["count"] == 1
    o = pc("temporal_order/pos", "dirty", P("temporal_order", {"entity": "device", "before": "purchased_at",
                                                                "after": "deployed_at"}))
    assert o["count"] == 1
    pc("temporal_order/neg", "clean", P("temporal_order", {"entity": "device", "before": "purchased_at",
                                                            "after": "deployed_at"}))
    o = pc("claim_check/pos", "dirty", P("claim_check", {"claim": C_FALSE, "expect": "holding"}))
    assert o["count"] == 1
    pc("claim_check/neg", "dirty", P("claim_check", {"claim": C_HOLD, "expect": "holding"}))
    o = pc("field_authority_drift/pos", "dirty", P("field_authority_drift", {"entity": "device", "field": "location"}),
           "SN-0001 has a dissenting scanner; SN-0003 fell through to the scanner")
    assert o["count"] == 2
    pc("field_authority_drift/neg", "clean", P("field_authority_drift", {"entity": "device", "field": "location"}))
    o = pc("field_authority_drift/erasable", "dirty", P("field_authority_drift", {"entity": "device", "field": "owner"}))
    assert o["count"] == 1
    # data_quality rules
    dq = [("required", "serial", None, 2), ("type", "asset_no", "integer", 1), ("type", "cost", "decimal", 1),
          ("enum", "status", ["active", "retired"], 1), ("length_range", "serial", {"min": 6, "max": 6}, 1),
          ("int_range", "asset_no", {"min": 1, "max": 8}, 2), ("decimal_range", "cost", {"min": "0", "max": "100"}, 2),
          ("format", "purchased_at", "gp-time-v1", 1), ("format", "label", "base64url", 1),
          ("format", "serial", "ascii-printable", 1), ("format", "serial", "nfc", 0)]
    for rule, field, arg, n in dq:
        params = {"entity": "device", "field": field, "rule": rule}
        if arg is not None:
            params["arg"] = arg
        o = pc("data_quality/%s/%s" % (rule, arg if isinstance(arg, str) else field), "dirty", P("data_quality", params))
        assert o["count"] == n, (rule, field, o)
        pc("data_quality/%s/%s/neg" % (rule, arg if isinstance(arg, str) else field), "clean",
           P("data_quality", params))
    # deterministic ordering: findings by JCS bytes, keys by JCS bytes (not insertion, not UTF-16)
    o = pc("order/value_mismatch", "order", P("value_mismatch", {"entity": "device", "field": "location",
                                                                  "sources": [DIR, SCAN]}),
           "JCS puts member a before key, so SN-0002 (a=room-1) sorts before SN-0001 (a=room-9)")
    assert [f["key"] for f in o["findings"]] == ["SN-0002", "SN-0001"]
    o = pc("order/duplicate_serial-non-bmp", "order", P("duplicate_serial", {"entity": "device", "field": "serial"}),
           "keys sort by UTF-8 bytes of their JCS form: U+FB01 before U+1F333 (UTF-16 order would invert them)")
    assert o["findings"][0]["keys"] == ["SN-0003", "SN-\ufb01", "SN-\U0001F333"]
    # max_findings and assurance
    o = pc("max_findings-tolerates", "dirty", P("value_mismatch", {"entity": "device", "field": "location",
                                                                    "sources": [DIR, SCAN]}, mf=1))
    assert o["passed"] and o["count"] == 1
    o = pc("open-world-not-detected", "open", P("value_mismatch", {"entity": "site", "field": "address",
                                                                    "sources": [DIR, SCAN]}),
           "zero findings on an open-world set is not_detected, never absent")
    assert o["assurance"] == "not_detected"
    # E_PRED: closed catalog, closed params, no Draft 0.1 expr
    bad = [
        ("unknown-detector", P("regex_match", {"entity": "device", "field": "serial"})),
        ("undeclared-param", P("value_mismatch", {"entity": "device", "field": "location", "sources": [DIR, SCAN],
                                                  "op": "ne"})),
        ("missing-param", P("value_mismatch", {"entity": "device", "field": "location"})),
        ("draft01-expr-string", "device.location != scanner.location"),
        ("draft01-expr-member", {"lang": "gp-pred-v1", "expr": "count(device where owner == null) == 0"}),
        ("wrong-lang", {"lang": "gp-pred-v0", "detector": "missing_record",
                        "params": {"entity": "device", "field": "owner"}}),
        ("sources-one", P("value_mismatch", {"entity": "device", "field": "location", "sources": [DIR]})),
        ("sources-same", P("value_mismatch", {"entity": "device", "field": "location", "sources": [DIR, DIR]})),
        ("erasable-ledger_gap", P("ledger_gap", {"entity": "device", "field": "owner"})),
        ("erasable-data_quality", P("data_quality", {"entity": "device", "field": "owner", "rule": "required"})),
        ("erasable-where", P("missing_record", {"entity": "device", "field": "serial", "where": {"owner": "u-0193"}})),
        ("erasable-group_by", P("aggregate_variance", {"entity": "device", "field": "cost", "group_by": "owner",
                                                       "source_a": DIR, "source_b": BOOKS, "tolerance": "0"})),
        ("missing_record-open-world", P("missing_record", {"entity": "site", "field": "address"})),
        ("tolerance-float", P("aggregate_variance", {"entity": "device", "field": "cost", "source_a": DIR,
                                                     "source_b": BOOKS, "tolerance": 0.5})),
        ("tolerance-19-digits", P("aggregate_variance", {"entity": "device", "field": "cost", "source_a": DIR,
                                                         "source_b": BOOKS, "tolerance": "0.0000000000000000001"})),
        ("decimal_range-number", P("data_quality", {"entity": "device", "field": "cost", "rule": "decimal_range",
                                                    "arg": {"min": 0, "max": "100"}})),
        ("both-source_b-and-expected", P("aggregate_variance", {"entity": "device", "field": "cost", "source_a": DIR,
                                                                "source_b": BOOKS, "expected": "1", "tolerance": "0"})),
        ("required-with-arg", P("data_quality", {"entity": "device", "field": "serial", "rule": "required", "arg": 1})),
        ("unknown-rule", P("data_quality", {"entity": "device", "field": "serial", "rule": "regex", "arg": ".*"})),
        ("unknown-format", P("data_quality", {"entity": "device", "field": "serial", "rule": "format", "arg": "email"})),
        ("range-extra-member", P("data_quality", {"entity": "device", "field": "asset_no", "rule": "int_range",
                                                  "arg": {"min": 1, "max": 2, "step": 1}})),
        ("max_findings-negative", P("missing_record", {"entity": "device", "field": "owner"}, mf=-1)),
        ("max_findings-fraction", P("missing_record", {"entity": "device", "field": "owner"}, mf=1.5)),
        ("entity-undeclared", P("missing_record", {"entity": "laptop", "field": "owner"})),
        ("conflicts-malformed", P("status_conflict", {"entity": "device", "field": "status", "source_a": DIR,
                                                      "source_b": SCAN, "conflicts": [["retired"]]})),
        ("claim-id-malformed", P("claim_check", {"claim": "contract-1", "expect": "holding"})),
        ("claim-unknown", P("claim_check", {"claim": "gp1:sha256:" + "0" * 64, "expect": "holding"})),
        ("drift-unranked-field", P("field_authority_drift", {"entity": "device", "field": "serial"})),
        ("where-not-object", P("missing_record", {"entity": "device", "field": "owner", "where": [["status", "active"]]})),
    ]
    for name, pred in bad:
        pc("E_PRED/" + name, "dirty", pred, expect_code="E_PRED")

    # evidence tiers
    tiers = []
    contract = P("value_mismatch", {"entity": "device", "field": "location", "sources": [DIR, SCAN]})

    def tc(name, t, receipts, expect, note="", pred=None):
        got = g.claim_status(pred or contract, tabs[t], receipts)
        for k, v in expect.items():
            assert got[k] == v, (name, k, got)
        tiers.append({"name": name, "note": note, "tables": t, "contract": pred or contract,
                      "receipts": receipts, "expect": got})

    closed0 = {"world": "closed", "findings": 0}
    open0 = {"world": "open", "findings": 0}
    tc("untested", "clean", [], {"status": "untested", "field_contradiction": False})
    tc("survived-closed-probe", "clean", [{"verdict": "survived_validation", "probe": closed0}], {"status": "holding"})
    tc("open-world-cannot-prove-absence", "clean",
       [{"verdict": "falsified_in_validation", "probe": None}, {"verdict": "survived_validation", "probe": open0}],
       {"status": "falsified", "flagged": True}, "T1: not_detected never restores a falsified claim")
    tc("open-world-cannot-establish-holding", "clean", [{"verdict": "survived_validation", "probe": open0}],
       {"status": "untested", "flagged": True}, "T1: not_detected cannot move untested to holding")
    tc("closed-probe-restores", "clean",
       [{"verdict": "falsified_in_validation", "probe": None}, {"verdict": "survived_validation", "probe": closed0}],
       {"status": "holding", "flagged": False})
    tc("survival-without-probe-after-falsification", "clean",
       [{"verdict": "falsified_in_validation", "probe": None}, {"verdict": "survived_validation", "probe": None}],
       {"status": "falsified", "flagged": True}, "section 7.3: must cite a probe run after the falsification")
    tc("field-contradiction-unsuppressible", "dirty", [{"verdict": "survived_validation", "probe": closed0}],
       {"status": "falsified", "field_contradiction": True},
       "T2: live Field evidence fails the contract; the holding receipt cannot hide it")
    tc("inconclusive-cannot-suppress", "dirty",
       [{"verdict": "survived_validation", "probe": closed0}, {"verdict": "inconclusive", "probe": None}],
       {"status": "falsified", "field_contradiction": True})
    tc("untested-still-falsified-by-field", "dirty", [], {"status": "falsified", "field_contradiction": True})
    tc("tolerance-is-part-of-the-contract", "dirty", [{"verdict": "survived_validation", "probe": closed0}],
       {"status": "holding", "field_contradiction": False}, "max_findings 1 tolerates the single mismatch",
       pred=P("value_mismatch", {"entity": "device", "field": "location", "sources": [DIR, SCAN]}, mf=1))

    decs = []
    for s in ["0", "-0", "1", "1.0", "1.50", "-2.000000000000000001", "0.000000000000000001", "123456789012345678.9",
              "1.", ".5", "+1", "1e3", "0x10", "1.0000000000000000001", " 1", "\u0661"]:
        v = g.dec_parse(s)
        decs.append({"s": s, "canonical": None if v is None else g.dec_str(v)})
    sums = []
    for a, bb in [("0.1", "0.2"), ("100.10", "0.3"), ("-0.000000000000000001", "0.000000000000000001"),
                  ("9007199254740993", "0.000000000000000001")]:
        sums.append({"a": a, "b": bb, "sum": g.dec_str(g.dec_parse(a) + g.dec_parse(bb))})
    assert sums[0]["sum"] == "0.3"

    cli = []
    cli_case(cli, "pred-value-mismatch", ["pred"],
             g.jcs({"predicate": cases[0]["predicate"], "tables": tabs["dirty"]}))
    cli_case(cli, "pred-expr-rejected", ["pred"],
             g.jcs({"predicate": "device.owner == null", "tables": tabs["dirty"]}))
    out = header("16-predicates", "RFC-0001 Draft 0.2 sections 7.2, 7.3, 8.2, 10.1, 10.2")
    out.update({"tables": tabs, "cases": cases, "tier_cases": tiers, "decimal_cases": decs, "decimal_sums": sums,
                "cli_cases": cli})
    return out


# --------------------------------------------------------------------------
# 17 Vault AEAD_AES_256_GCM
# --------------------------------------------------------------------------
def field_ev(b, signer, sn, value, note="", expect="accept"):
    salt = H("salt/%s/%d" % (sn, b.n))[:16]
    disc = g.make_disclosure(salt, "value", value)
    dg = g.disclosure_digest(disc)
    decoys = [g.b64e(H("decoy/%s/%d/%d" % (sn, b.n, i))) for i in range(3)]
    body = {"tier": "field", "source": DIR, "entity": "device", "key": sn, "field": "owner",
            "observed_at": ts(b.n), "_sd": sorted([dg] + decoys)}
    b.add(signer, "evidence", body, expect=expect, note=note, sd=True, disclosures=[disc])
    return dg, disc


def v17():
    kat = []
    gs = bytes.fromhex("feffe9928665731c6d6a8f9467308308" * 2)
    gp_ = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
    ga = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    spec = [
        ("gcm-spec-tc13", bytes(32), bytes(12), b"", b"", "530f8afbc74536b9a963b4f1c4cb738b"),
        ("gcm-spec-tc14", bytes(32), bytes(12), b"", bytes(16), "d0d1c8a799996bf0265b98b5d48ab919"),
        ("gcm-spec-tc15", gs, bytes.fromhex("cafebabefacedbaddecaf888"), b"", gp_, "b094dac5d93471bdec1a502270e3cc6c"),
        ("gcm-spec-tc16", gs, bytes.fromhex("cafebabefacedbaddecaf888"), ga, gp_[:60], "76fc6ece0f4e1768cddf8853bb2d551b"),
        ("gcm-spec-tc17", gs, bytes.fromhex("cafebabefacedbad"), ga, gp_[:60], "3a337dbf46a792c45e454913fe2ea8f2"),
        ("gcm-spec-tc18", gs, bytes.fromhex("9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
                                            "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b"),
         ga, gp_[:60], "a44a8266ee1c8eb0c8b5d4cf5ae9f19a"),
    ]
    for name, k, iv, a, p, t in spec:
        ct, tg = g.gcm_encrypt(k, iv, a, p)
        assert tg.hex() == t, name
        kat.append({"name": name, "source": "GCM specification (NIST modes submission), AES-256 test cases 13-18",
                    "key": k.hex(), "iv": iv.hex(), "aad": a.hex(), "pt": p.hex(), "ct": ct.hex(), "tag": tg.hex()})
    assert kat[1]["ct"] == "cea7403d4d606b6e074ec5d3baf39d18"
    dkat = []
    for r in cavp_gcm256_subset.ROWS:
        name = "%s/iv%d-pt%d-aad%d/count%d" % (r["set"], r["ivlen"], r["ptlen"], r["aadlen"], r["count"])
        k, iv, a = bytes.fromhex(r["key"]), bytes.fromhex(r["iv"]), bytes.fromhex(r["aad"])
        if r["set"] == "gcmEncryptExtIV256":
            ct, tg = g.gcm_encrypt(k, iv, a, bytes.fromhex(r["pt"]))
            assert ct.hex() == r["ct"] and tg.hex() == r["tag"], name
            kat.append({"name": name, "source": "NIST CAVP gcmEncryptExtIV256.rsp", "key": r["key"], "iv": r["iv"],
                        "aad": r["aad"], "pt": r["pt"], "ct": r["ct"], "tag": r["tag"]})
        else:
            try:
                pt = g.gcm_decrypt(k, iv, a, bytes.fromhex(r["ct"]), bytes.fromhex(r["tag"]))
                out = {"pt": pt.hex()}
                assert not r.get("fail") and pt.hex() == r["pt"]
            except g.GPError as e:
                assert r.get("fail")
                out = {"error": e.code}
            dkat.append({"name": name, "source": "NIST CAVP gcmDecrypt256.rsp", "key": r["key"], "iv": r["iv"],
                         "aad": r["aad"], "ct": r["ct"], "tag": r["tag"], "expect": out})

    # RFC 5116 interface edge cases
    aead = []
    k32, n12 = H("aead/key"), H("aead/nonce")[:12]

    def ac(name, op, key, nonce, aad, data, note=""):
        try:
            if op == "seal":
                out = {"sealed": g.aead_seal(key, nonce, aad, data).hex()}
            else:
                out = {"pt": g.aead_open(key, nonce, aad, data).hex()}
        except g.GPError as e:
            out = {"error": e.code}
        aead.append({"name": name, "note": note, "op": op, "key": key.hex(), "nonce": nonce.hex(), "aad": aad.hex(),
                     "data": data.hex(), "expect": out})
        return out

    good = ac("seal-ok", "seal", k32, n12, b"aad", b"plaintext")
    sealed = bytes.fromhex(good["sealed"])
    ac("seal-empty", "seal", k32, n12, b"", b"")
    ac("open-ok", "open", k32, n12, b"aad", sealed)
    ac("seal-key-31", "seal", k32[:31], n12, b"", b"x")
    ac("seal-key-16", "seal", k32[:16], n12, b"", b"x", "AES-128 keys are not AEAD_AES_256_GCM")
    ac("seal-nonce-8", "seal", k32, n12[:8], b"", b"x", "RFC 5116: N_MIN = N_MAX = 12 octets")
    ac("seal-nonce-16", "seal", k32, n12 + b"\x00" * 4, b"", b"x")
    ac("open-short", "open", k32, n12, b"", sealed[:15], "shorter than the 16-octet tag")
    ac("open-flip-ct", "open", k32, n12, b"aad", bytes([sealed[0] ^ 1]) + sealed[1:])
    ac("open-flip-tag", "open", k32, n12, b"aad", sealed[:-1] + bytes([sealed[-1] ^ 0x80]))
    ac("open-wrong-aad", "open", k32, n12, b"aae", sealed)
    ac("open-truncated-tag", "open", k32, n12, b"aad", sealed[:-4], "a 12-octet tag is not accepted")

    # vault records
    grove = "grove:sha256:" + H("grove/17").hex()
    pid = "gp1:sha256:" + H("packet/17").hex()
    disc = g.make_disclosure(H("salt/17")[:16], "value", "u-0193")
    other = g.make_disclosure(H("salt/17b")[:16], "value", "u-0207")
    dk, dn = dash_bytes("vault/key", 32), dash_bytes("vault/nonce", 12)
    rec = g.vault_seal_record(dk, dn, grove, "ep-0001", pid, "/body/value", disc)
    recs = [{"name": "seal-dash-key-and-nonce", "key": g.b64e(dk), "nonce": g.b64e(dn), "grove": grove,
             "epoch": "ep-0001", "packet": pid, "pointer": "/body/value", "disclosure": disc,
             "aad_hex": g.vault_aad(grove, "ep-0001", pid, "/body/value", g.disclosure_digest(disc)).hex(),
             "expect": rec}]
    opens = []

    def oc(name, r, key, note=""):
        try:
            out = {"disclosure": g.vault_open_record(r, key)}
        except g.GPError as e:
            out = {"error": e.code}
        opens.append({"name": name, "note": note, "record": r, "key": key, "expect": out})
        return out

    def mod(**kw):
        r = copy.deepcopy(rec)
        r.update(kw)
        return r
    K = g.b64e(dk)
    ct = g.b64d(rec["ct"])
    tg = g.b64d(rec["tag"])
    assert oc("valid", rec, K) == {"disclosure": disc}
    oc("modified-ciphertext", mod(ct=g.b64e(bytes([ct[0] ^ 1]) + ct[1:])), K)
    oc("modified-tag", mod(tag=g.b64e(tg[:-1] + bytes([tg[-1] ^ 1]))), K)
    oc("wrong-grove", mod(grove="grove:sha256:" + H("grove/other").hex()), K, "AAD binds the grove")
    oc("wrong-epoch", mod(epoch="ep-0002"), K, "AAD binds the epoch")
    oc("wrong-packet", mod(packet="gp1:sha256:" + H("packet/other").hex()), K, "AAD binds the packet id")
    oc("wrong-pointer", mod(pointer="/body/owner"), K, "AAD binds the JSON pointer")
    oc("wrong-digest", mod(digest=g.disclosure_digest(other)), K, "AAD binds the disclosure digest")
    oc("wrong-key", rec, g.b64e(H("vault/other-key")))
    oc("nonce-8-bytes", mod(nonce=g.b64e(dn[:8])), K)
    oc("nonce-16-bytes", mod(nonce=g.b64e(dn + b"\x00" * 4)), K)
    oc("tag-12-bytes", mod(tag=g.b64e(tg[:12])), K)
    oc("key-16-bytes", rec, g.b64e(dk[:16]))
    oc("key-33-bytes", rec, g.b64e(dk + b"\x00"))
    oc("key-destroyed", rec, None, "crypto-shredded: the data key no longer exists")
    oc("unknown-member", mod(**{"x-note": "hi"}), K)
    oc("alg-other", mod(alg="AES-GCM"), K)
    oc("nonce-padded", mod(nonce=rec["nonce"] + "="), K, "non-canonical base64url")
    swap = g.vault_seal_record(dk, dn, grove, "ep-0001", pid, "/body/value", other)
    swap["digest"] = rec["digest"]
    aad = g.vault_aad(grove, "ep-0001", pid, "/body/value", rec["digest"])
    sealed2 = g.aead_seal(dk, dn, aad, other.encode("ascii"))
    swap["ct"], swap["tag"] = g.b64e(sealed2[:-16]), g.b64e(sealed2[-16:])
    oc("plaintext-not-committed-disclosure", swap, K,
       "authentic ciphertext, but its plaintext is not the disclosure named by digest")
    uniq = []
    r2 = g.vault_seal_record(H("vault/k2"), H("vault/n2")[:12], grove, "ep-0001", pid, "/body/value", other)
    r3 = g.vault_seal_record(H("vault/k3"), dn, grove, "ep-0001", pid, "/body/value", other)
    for name, new_rec, new_key in [("distinct", r2, H("vault/k2")), ("nonce-reused", r3, H("vault/k3")),
                                   ("key-reused", r2, dk)]:
        try:
            g.vault_check_unique({rec["digest"]: rec}, {rec["digest"]: K}, new_rec, new_key)
            out = {"ok": True}
        except g.GPError as e:
            out = {"error": e.code}
        uniq.append({"name": name, "records": {rec["digest"]: rec}, "data_keys": {rec["digest"]: K},
                     "new_record": new_rec, "new_key": g.b64e(new_key), "expect": out})

    # crypto-shredding round trip through Intake with an AEAD vault
    KK = Keys()
    gen = genesis(KK, KEEPERS)
    b = Builder(KK, gen, aead_vault())
    plain = Builder(KK, gen, plain_vault())
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"])
    d1, disc1 = field_ev(b, "alder-laptop", "SN-0001", "u-0193", "erasable owner sealed in the vault")
    d2, _ = field_ev(b, "alder-laptop", "SN-0002", "u-0207")
    b.checkpoint()
    ir = b.add("ash-laptop", "intent", {"hand": "grove:config", "op": "rotate_epoch",
                                        "target": {"epoch": "ep-0002", "pack": "pack:inventory@4",
                                                   "commit": g.epoch_commit("ep-0002", MATCH["ep-0002"])}})
    approve(b, "birch-laptop", ir)
    approve(b, "cedar-laptop", ir, note="re-tag decrypts each live record with its data key")
    d3, _ = field_ev(b, "alder-laptop", "SN-0003", "u-0193", "same value, new epoch")
    assert b.grove.erasable[d3]["tag"] == b.grove.erasable[d1]["tag"]
    b.checkpoint()
    before = copy.deepcopy(b.grove.vault)
    ie = b.add("alder-laptop", "intent", {"hand": "grove:vault", "op": "erase", "target": {"digests": [d1]}})
    approve(b, "birch-phone", ie)
    approve(b, "ash-laptop", ie, note="2 keepers: data key destroyed, ciphertext record kept")
    b.checkpoint()
    for e in b.entries:  # identical packets through a v1.1 plaintext vault
        en = {"packet": e["packet"]}
        if "disclosures" in e:
            en["disclosures"] = e["disclosures"]
        plain.grove.submit(en)
    assert plain.grove.state_hash() == b.grove.state_hash()
    va = b.grove.vault
    assert d1 not in va["data_keys"] and d1 in va["records"]
    nonces = [r["nonce"] for r in va["records"].values()]
    assert len(set(nonces)) == len(nonces)
    s = b.scenario("17.1-crypto-shred-round-trip",
                   "AEAD vault: seal on intake, decrypt to re-tag, destroy a data key, replay without the vault.")
    s["expect"]["vault_records"] = va["records"]
    s["expect"]["vault_data_keys_after"] = sorted(va["data_keys"])
    s["expect"]["vault_data_keys_before_erase"] = before["data_keys"]
    s["expect"]["match_keys_after"] = sorted(va["match_keys"])
    s["expect"]["plaintext_vault_state_hash"] = plain.grove.state_hash()
    s["expect"]["open_after"] = {d1: {"error": "E_VAULT_SHREDDED"}, d2: {"disclosure": g.vault_open_record(
        va["records"][d2], va["data_keys"][d2])}}
    s["expect"]["open_before_erase"] = {d1: {"disclosure": disc1}}
    s["expect"]["erased"] = [d1]

    cli = []
    cli_case(cli, "aead-seal-dash-key", ["aead-seal", "--key=" + g.b64e(dk), "--nonce=" + g.b64e(dn), "--aad="],
             b"hello vault", "key and nonce both start with '-'")
    code, o = cli_case(cli, "aead-seal-aad", ["aead-seal", "--key=" + g.b64e(dk), "--nonce=" + g.b64e(dn),
                                              "--aad=" + g.b64e(b"grove-packet.v1/vault\n")], b"")
    cli_case(cli, "aead-open-dash-key", ["aead-open", "--key=" + g.b64e(dk), "--nonce=" + g.b64e(dn),
                                         "--aad=" + g.b64e(b"grove-packet.v1/vault\n")], o)
    cli_case(cli, "aead-open-tampered", ["aead-open", "--key=" + g.b64e(dk), "--nonce=" + g.b64e(dn), "--aad="],
             g.b64e(g.aead_seal(dk, dn, b"", b"x")[:-1] + b"\x00").encode("ascii") + b"\n")
    cli_case(cli, "aead-seal-short-nonce", ["aead-seal", "--key=" + g.b64e(dk), "--nonce=" + g.b64e(dn[:8]), "--aad="],
             b"x")
    cli_case(cli, "vault-seal", ["vault-seal", "--key=" + g.b64e(dk), "--nonce=" + g.b64e(dn), "--grove=" + grove,
                                 "--epoch=ep-0001", "--packet=" + pid, "--pointer=/body/value"],
             disc.encode("ascii") + b"\n")
    cli_case(cli, "vault-open", ["vault-open", "--key=" + g.b64e(dk)], g.jcs(rec))
    cli_case(cli, "vault-open-wrong-epoch", ["vault-open", "--key=" + g.b64e(dk)], g.jcs(mod(epoch="ep-0002")))
    cli_case(cli, "two-token-dash-key", ["aead-seal", "--key", g.b64e(dk), "--nonce=" + g.b64e(dn), "--aad="], b"x",
             "the two-token form cannot carry a '-'-prefixed value: usage error")
    out = header("17-vault-aead", "RFC-0001 Draft 0.2 sections 8.1, 8.4, 8.5; RFC 5116; NIST SP 800-38D")
    out.update({"keys": KK.labels, "gcm_kat": kat, "gcm_decrypt_kat": dkat, "aead_cases": aead,
                "vault_records": recs, "open_cases": opens, "uniqueness_cases": uniq, "scenarios": [s],
                "cli_cases": cli})
    return out


# --------------------------------------------------------------------------
# 18 RFC 9162 Merkle proofs and Ring 2 checkpoints
# --------------------------------------------------------------------------
def naive_root(leaves):
    def mt(ls):
        if len(ls) == 1:
            return hashlib.sha256(ls[0]).digest()
        k = g._k(len(ls))
        return hashlib.sha256(mt(ls[:k]) + mt(ls[k:])).digest()
    return mt(leaves)


def v18():
    leaves = [g.jcs({"log_index": i, "packet": "gp1:sha256:" + H("leaf/%d" % i).hex(), "intake": {}})
              for i in range(16)]
    sizes = [0, 1, 2, 3, 4, 7, 8, 15, 16]
    roots = {str(n): g.mth(leaves[:n]).hex() for n in sizes}
    assert roots["0"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    inc = []

    def ic(name, leaf, index, size, proof, root, note=""):
        try:
            g.verify_inclusion(leaf, index, size, proof, root)
            out = {"ok": True}
        except g.GPError as e:
            out = {"error": e.code}
        inc.append({"name": name, "note": note, "leaf": leaf, "index": index, "size": size, "proof": proof,
                    "root": root, "expect": out})
        return out

    for n in sizes[1:]:
        for i in range(n):
            pr = [h.hex() for h in g.inclusion_path(i, leaves[:n])]
            assert ic("valid/%d-of-%d" % (i, n), leaves[i].hex(), i, n, pr, roots[str(n)]) == {"ok": True}
    pr = [h.hex() for h in g.inclusion_path(5, leaves[:15])]
    L5, R15, R16 = leaves[5].hex(), roots["15"], roots["16"]
    flip = lambda h: h[:-1] + ("0" if h[-1] != "0" else "1")  # noqa: E731
    ic("tampered-sibling", L5, 5, 15, [flip(pr[0])] + pr[1:], R15)
    ic("tampered-leaf", leaves[6].hex(), 5, 15, pr, R15)
    ic("wrong-index-in-range", L5, 4, 15, pr, R15)
    ic("index-equals-size", L5, 15, 15, pr, R15)
    ic("index-negative", L5, -1, 15, pr, R15)
    ic("wrong-tree-size", L5, 5, 16, pr, R16, "proof for size 15 checked as size 16")
    o = ic("size-not-bound-by-proof", L5, 5, 14, pr, R15,
           "RFC 9162 property: a left-subtree path also fits size 14, so tree_size must come from the signed checkpoint")
    assert o == {"ok": True}
    ic("trailing-garbage", L5, 5, 15, pr + [pr[0]], R15, "extra hash after a complete path")
    ic("truncated", L5, 5, 15, pr[:-1], R15)
    o = ic("overlong-proof-claims-smaller-tree", leaves[1].hex(), 0, 1, [g.leaf_hash(leaves[0]).hex()], roots["2"],
           "leaf 1 of a 2-leaf tree posing as leaf 0 of a 1-leaf tree; only the proof-length bound rejects it")
    assert o == {"error": "E_MERKLE_PROOF"}
    ic("wrong-root", L5, 5, 15, pr, R16)
    ic("uppercase-hex", L5, 5, 15, [pr[0].upper()] + pr[1:], R15)
    ic("short-hash", L5, 5, 15, [pr[0][:62]] + pr[1:], R15)
    ic("size-zero", L5, 0, 0, [], roots["0"])
    # second preimage: present an interior node's children as a 64-byte leaf
    lh = [g.leaf_hash(x) for x in leaves[:4]]
    n01, n23 = g.node_hash(lh[0], lh[1]), g.node_hash(lh[2], lh[3])
    nl = [hashlib.sha256(x).digest() for x in leaves[:4]]
    nn01, nn23 = hashlib.sha256(nl[0] + nl[1]).digest(), hashlib.sha256(nl[2] + nl[3]).digest()
    assert hashlib.sha256(nn01 + nn23).digest() == naive_root(leaves[:4])
    naive_forgery = naive_root([nl[0] + nl[1], nl[2] + nl[3]])
    assert naive_forgery == naive_root(leaves[:4])  # the hazard RFC 9162 domain separation removes
    o = ic("second-preimage-leaf-as-node", (lh[0] + lh[1]).hex(), 0, 2, [n23.hex()], roots["4"],
           "a 64-byte leaf equal to the children of an interior node; 0x00/0x01 prefixes keep it out")
    assert o == {"error": "E_MERKLE_PROOF"}
    preimage = {"leaves_hex": [x.hex() for x in leaves[:4]], "forged_leaves_hex": [(nl[0] + nl[1]).hex(),
                                                                                   (nl[2] + nl[3]).hex()],
                "naive_root_equal": True, "rfc9162_root_equal": g.mth([lh[0] + lh[1], lh[2] + lh[3]]) == g.mth(leaves[:4])}
    assert preimage["rfc9162_root_equal"] is False
    con = []

    def cc(name, m, n, rm, rn, proof, note=""):
        try:
            g.verify_consistency(m, n, rm, rn, proof)
            out = {"ok": True}
        except g.GPError as e:
            out = {"error": e.code}
        con.append({"name": name, "note": note, "first": m, "second": n, "root1": rm, "root2": rn, "proof": proof,
                    "expect": out})
        return out

    for i, m in enumerate(sizes):
        for n in sizes[i:]:
            pr = [h.hex() for h in g.consistency_path(m, leaves[:n])]
            assert cc("valid/%d-to-%d" % (m, n), m, n, roots[str(m)], roots[str(n)], pr) == {"ok": True}
    pr = [h.hex() for h in g.consistency_path(7, leaves[:15])]
    split = list(leaves[:15])
    split[9] = g.jcs({"log_index": 9, "packet": "gp1:sha256:" + H("leaf/9/split").hex(), "intake": {}})
    split_root = g.mth(split).hex()
    cc("split-view-second-root", 7, 15, roots["7"], split_root, pr, "equivocation: a different 15-entry tree")
    rewritten = list(leaves[:15])
    rewritten[3] = g.jcs({"log_index": 3, "packet": "gp1:sha256:" + H("leaf/3/rewrite").hex(), "intake": {}})
    cc("history-rewrite", 7, 15, g.mth(rewritten[:7]).hex(), g.mth(rewritten).hex(), pr,
       "a rewritten prefix cannot reuse the honest proof")
    cc("forged-first-root", 7, 15, flip(roots["7"]), roots["15"], pr)
    cc("tampered-proof", 7, 15, roots["7"], roots["15"], [flip(pr[0])] + pr[1:])
    cc("trailing-garbage", 7, 15, roots["7"], roots["15"], pr + [pr[0]])
    cc("truncated", 7, 15, roots["7"], roots["15"], pr[:-1])
    cc("empty-proof", 7, 15, roots["7"], roots["15"], [])
    cc("first-greater", 15, 7, roots["15"], roots["7"], pr)
    cc("equal-sizes-nonempty-proof", 8, 8, roots["8"], roots["8"], [roots["8"]])
    cc("equal-sizes-different-roots", 8, 8, roots["8"], roots["7"], [])
    cc("zero-wrong-root", 0, 8, roots["1"], roots["8"], [])

    # Ring 2 Grove, keeper co-signed checkpoints
    K = Keys()
    gen = genesis(K, KEEPERS, ring=2, name="Example Ring 2 Grove (example.invalid)")
    b = Builder(K, gen, plain_vault())
    enroll(b, "ash-laptop", "m-alder", "alder-laptop", ["steward"])
    enroll(b, "ash-laptop", "m-hazel", "hazel-laptop", ["approver"])
    enroll(b, "ash-laptop", "m-juniper", "juniper-laptop", ["approver"])
    decision(b, "alder-laptop", "Ring 2 pilot go?")
    it = b.add("alder-laptop", "intent", {"hand": DIR, "op": "set_field",
                                          "target": {"entity": "device", "key": "SN-0001", "field": "location"},
                                          "expect": "room-101", "to": "room-204"})
    approve(b, "hazel-laptop", it)
    b.add("ash-laptop", "key", {"op": "retire", "key": K.key("cedar-laptop"), "reason": "retired",
                                "effective_at": b.grove.log_size + 2}, note="cedar retires two entries later")
    decision(b, "alder-laptop", "Post-retirement entry")
    decision(b, "alder-laptop", "Another entry")
    rec = b.records
    snap = {}
    rp = g.Grove(gen, mode="replay")
    for r in rec:
        rp.submit(r)
        snap[rp.log_size] = {"head": rp.head.hex(), "root": rp.merkle_root().hex(), "state_hash": rp.state_hash(),
                             "grove": copy.deepcopy(rp)}
    total = rp.log_size

    def cpobj(n, **kw):
        c = {"v": "gp-checkpoint-v1", "grove": rp.grove, "ring": 2, "log_size": n, "head": snap[n]["head"],
             "root": snap[n]["root"], "state_hash": snap[n]["state_hash"], "time": ts(100 + n)}
        c.update(kw)
        return c

    cps = []

    def cp(name, env, expect, note=""):
        gr = snap[env["checkpoint"]["log_size"]]["grove"] if env["checkpoint"]["log_size"] in snap else rp
        try:
            g.verify_checkpoint(env, gr)
            got = "accept"
        except g.GPError as e:
            got = e.code
        assert got == expect, (name, got)
        cps.append({"name": name, "note": note, "envelope": env, "expect": expect})
        return env

    S = K.seed
    c4 = cp("valid-at-4", g.sign_checkpoint(cpobj(4), [S("ash-laptop"), S("birch-laptop")]), "accept")
    c7 = cp("valid-at-7-retiring-keeper-still-active", g.sign_checkpoint(cpobj(7), [S("ash-laptop"), S("cedar-laptop")]),
            "accept", "cedar's retirement takes effect at index 8")
    cN = cp("valid-at-end", g.sign_checkpoint(cpobj(total), [S("birch-phone"), S("ash-laptop")]), "accept")
    cp("one-keeper", g.sign_checkpoint(cpobj(4), [S("ash-laptop")]), "E_CHECKPOINT_QUORUM")
    cp("one-member-two-devices", g.sign_checkpoint(cpobj(4), [S("birch-laptop"), S("birch-phone")]),
       "E_CHECKPOINT_QUORUM", "K1: two keeper devices of one member count once")
    cp("non-keeper-signer", g.sign_checkpoint(cpobj(4), [S("ash-laptop"), S("birch-laptop"), S("alder-laptop")]),
       "E_CHECKPOINT_SIG", "a steward key is not a keeper")
    cp("unenrolled-signer", g.sign_checkpoint(cpobj(4), [S("ash-laptop"), S("rogue-laptop")]), "E_CHECKPOINT_SIG")
    cp("retired-keeper-signer", g.sign_checkpoint(cpobj(total), [S("ash-laptop"), S("cedar-laptop")]),
       "E_CHECKPOINT_SIG", "cedar's binding ended before this checkpoint")
    dup = g.sign_checkpoint(cpobj(4), [S("ash-laptop"), S("birch-laptop")])
    dup["sigs"].append(dup["sigs"][0])
    cp("duplicate-signer", dup, "E_CHECKPOINT_SIG")
    t = g.sign_checkpoint(cpobj(4), [S("ash-laptop"), S("birch-laptop")])
    t["checkpoint"]["root"] = flip(t["checkpoint"]["root"])
    cp("root-changed-after-signing", t, "E_CHECKPOINT_SIG")
    sv = cp("split-view-root-signed", g.sign_checkpoint(cpobj(7, root=split_root), [S("ash-laptop"), S("birch-laptop")]),
            "E_CHECKPOINT_MISMATCH", "keepers co-signed a root that this log does not produce")
    cp("state-hash-mismatch", g.sign_checkpoint(cpobj(7, state_hash=snap[6]["state_hash"]),
                                                [S("ash-laptop"), S("birch-laptop")]), "E_CHECKPOINT_MISMATCH")
    cp("head-mismatch", g.sign_checkpoint(cpobj(7, head=snap[6]["head"]), [S("ash-laptop"), S("birch-laptop")]),
       "E_CHECKPOINT_MISMATCH")
    cp("wrong-grove", g.sign_checkpoint(cpobj(4, grove="grove:sha256:" + H("grove/other").hex()),
                                        [S("ash-laptop"), S("birch-laptop")]), "E_AUDIENCE")
    cp("leap-second-time", g.sign_checkpoint(cpobj(4, time="2026-12-31T23:59:60Z"),
                                             [S("ash-laptop"), S("birch-laptop")]), "E_TIME")
    eq = []
    for name, a, bb in [("signed-split-view", c7, sv), ("same-checkpoint", c7, c7), ("different-sizes", c4, c7)]:
        res = g.checkpoint_equivocation(a, bb, snap[7]["grove"])
        eq.append({"name": name, "a": a, "b": bb, "expect": res})
    assert eq[0]["expect"] is True and eq[1]["expect"] is False
    leaves_log = rp.entries
    cons = []
    for a, bb in [(c4, c7), (c7, cN), (c4, cN)]:
        m, n = a["checkpoint"]["log_size"], bb["checkpoint"]["log_size"]
        cons.append({"first": m, "second": n, "proof": [h.hex() for h in g.consistency_path(m, leaves_log[:n])]})
    incl = [{"index": i, "proof": [h.hex() for h in g.inclusion_path(i, leaves_log)]} for i in range(total)]
    r1gen = genesis(K, KEEPERS, ring=1)
    r1 = g.Grove(r1gen, mode="replay")
    r1cp = g.sign_checkpoint({"v": "gp-checkpoint-v1", "grove": r1.grove, "ring": 1, "log_size": 0,
                              "head": r1.head.hex(), "root": r1.merkle_root().hex(), "state_hash": r1.state_hash(),
                              "time": ts(200)}, [S("ash-laptop"), S("birch-laptop")])
    try:
        g.verify_checkpoint(r1cp, r1)
        raise AssertionError("ring 1 checkpoint accepted")
    except g.GPError as e:
        assert e.code == "E_AUDIENCE"
    cli = []
    lv = g.jcs([x.hex() for x in leaves[:7]])
    cli_case(cli, "merkle-root-7", ["merkle-root"], lv)
    cli_case(cli, "merkle-root-0", ["merkle-root"], b"[]")
    cli_case(cli, "merkle-prove-3-of-7", ["merkle-prove", "--index=3"], lv)
    cli_case(cli, "merkle-verify-3-of-7", ["merkle-verify", "--index=3", "--size=7", "--root=" + roots["7"]],
             g.jcs({"leaf": leaves[3].hex(), "proof": [h.hex() for h in g.inclusion_path(3, leaves[:7])]}))
    cli_case(cli, "merkle-verify-wrong-index", ["merkle-verify", "--index=2", "--size=7", "--root=" + roots["7"]],
             g.jcs({"leaf": leaves[3].hex(), "proof": [h.hex() for h in g.inclusion_path(3, leaves[:7])]}))
    cli_case(cli, "merkle-consistency-3-7", ["merkle-consistency", "--first=3"], lv)
    cli_case(cli, "merkle-verify-consistency-3-7", ["merkle-verify-consistency", "--first=3", "--second=7",
                                                    "--root1=" + roots["3"], "--root2=" + roots["7"]],
             g.jcs([h.hex() for h in g.consistency_path(3, leaves[:7])]))
    cli_case(cli, "merkle-index-leading-zero", ["merkle-prove", "--index=03"], lv)
    out = header("18-merkle-ring2", "RFC-0001 Draft 0.2 sections 2, 4.10, 6.1 (K1); RFC 9162 section 2.1")
    out.update({"keys": K.labels, "leaves_hex": [x.hex() for x in leaves], "roots": roots,
                "inclusion_cases": inc, "consistency_cases": con, "second_preimage": preimage,
                "ring2": {"genesis": gen, "recorded_log": rec, "log_size": total,
                          "final": {"head": rp.head.hex(), "root": rp.merkle_root().hex(),
                                    "state_hash": rp.state_hash()},
                          "checkpoints": cps, "equivocation_cases": eq, "checkpoint_consistency": cons,
                          "entry_inclusion": incl},
                "ring1_checkpoint": {"genesis": r1gen, "envelope": r1cp, "expect": "E_AUDIENCE"},
                "cli_cases": cli})
    return out


def dump_bytes(obj):
    return (json.dumps(obj, indent=1, ensure_ascii=True, sort_keys=False) + "\n").encode("ascii")


def main(argv):
    out_dir = os.path.join(HERE, "..", "vectors")
    check = False
    for a in argv:
        if a.startswith("--out="):
            out_dir = a.split("=", 1)[1]
        elif a == "--check":
            check = True
        else:
            sys.stderr.write("unknown argument: %s\n" % a)
            return 2
    files = [("15-fork-quarantine.json", v15), ("16-predicates.json", v16), ("17-vault-aead.json", v17),
             ("18-merkle-ring2.json", v18)]
    bad = 0
    for name, fn in files:
        data = dump_bytes(fn())
        path = os.path.join(out_dir, name)
        if check:
            with open(path, "rb") as f:
                same = f.read() == data
            print(("same " if same else "DIFFERS ") + name)
            bad += not same
        else:
            os.makedirs(out_dir, exist_ok=True)
            with open(path, "wb") as f:
                f.write(data)
            print("wrote %s (%d bytes, sha256 %s)" % (name, len(data), hashlib.sha256(data).hexdigest()))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
