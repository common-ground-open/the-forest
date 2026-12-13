# SPDX-License-Identifier: Apache-2.0
"""Regression check: a replayed rejected packet must never quarantine an honest
device, and a Grove must stay governable while one Keeper is quarantined.

usage: python3 check_fork_replay.py [--forest=PATH] [--garden=reuse|burn]

Runs against conformance/v1.2/python/gp_v12.py. Python 3.9+ standard library only.
Exit 0 when every invariant holds, 1 when at least one is violated, 2 on usage error.

Four checks:

  vectors   After each shipped scenario in vectors 12, 13 and 15, every packet
            that scenario saw rejected is submitted again. None of those replays
            may quarantine a key.
  step10    An honest device has a packet rejected by a kind rule (R4 approver
            pool), sends a replacement, and the first packet is then replayed.
  step6     The same, where the first rejection is E_ROLE_UNENROLLED because
            the enrollment's effective_at had not been reached yet.
  liveness  One Keeper of a two-Keeper Grove (the K1 minimum) really does
            equivocate. The remaining members must still be able to clear the
            quarantine or seat another Keeper.

"step10" and "step6" model the Garden under two policies, because the right
behaviour depends on which rule the RFC ends up with:

  reuse   the replacement is signed at the SAME seq (RFC-0001 Draft 0.2, 4.9 row 4)
  burn    the replacement is signed at the NEXT seq, with prev = last accepted id

Each of those checks passes when at least one policy survives end to end:
replacement accepted, replay does not quarantine, and the device can keep
sending. --garden= forces a single policy.
"""
import copy
import hashlib
import json
import os
import sys

MARKER = os.path.join("conformance", "v1.2", "python", "gp_v12.py")
T0 = "2026-12-12T15:00:00Z"
EPOCH = "ep-0001"


def find_forest(explicit):
    starts = [explicit] if explicit else [os.getcwd(), os.path.dirname(os.path.abspath(__file__))]
    for start in starts:
        d = os.path.abspath(start)
        while True:
            if os.path.isfile(os.path.join(d, MARKER)):
                return d
            parent = os.path.dirname(d)
            if explicit or parent == d:
                break
            d = parent
    return None


class Sim:
    """A small Grove with deterministic test keys. Never reuse these seeds."""

    def __init__(self, g, keepers, quorum, verbose=True):
        self.g = g
        self.verbose = verbose
        self.chain = {}
        match_key = hashlib.sha256(b"check_fork_replay match key").digest()
        cfg = {
            "gp_genesis": g.GP, "name": "check_fork_replay (example.invalid)", "ring": 1,
            "created_at": T0,
            "kinds": ["approval", "decision", "evidence", "intent", "key", "receipt", "revoke"],
            "members": [{"member_id": "m-" + k, "device_id": k + "-laptop", "key": self.key(k + "-laptop"),
                         "roles": ["keeper"]} for k in keepers],
            "keeper_quorum": quorum,
            "epoch": {"id": EPOCH, "pack": "pack:inventory@3", "commit": g.epoch_commit(EPOCH, match_key)},
            "erasable": [],
        }
        genesis = g.sign_genesis(cfg, [self.seed(k + "-laptop") for k in keepers])
        self.grove = g.Grove(genesis, vault={"match_keys": {EPOCH: g.b64e(match_key)}, "data": {}})
        self.audience = {"grove": self.grove.grove, "ring": 1, "epoch": EPOCH}

    @staticmethod
    def seed(device):
        return hashlib.sha256(b"check_fork_replay test seed: " + device.encode("ascii")).digest()

    def key(self, device):
        return self.g.key_str(self.g.ed_public(self.seed(device)))

    def packet(self, device, kind, body, seq=None):
        """Sign a packet on the device's chain. seq=None means the next expected seq."""
        nxt, prev = self.chain.get(device, (0, None))
        p = {"gp": self.g.GP, "kind": kind, "issuer": {}, "audience": self.audience, "issued_at": T0,
             "chain": {"seq": nxt if seq is None else seq, "prev": prev}, "body": body,
             "provenance": {"authored_by": "human"}}
        return self.g.sign_packet(p, self.seed(device))

    def submit(self, device, p, note):
        try:
            rec = self.grove.submit({"packet": copy.deepcopy(p)})
            out = "quarantine" if "fork" in rec["intake"] else "accept"
            if out == "accept":
                self.chain[device] = (p["chain"]["seq"] + 1, p["id"])
        except self.g.GPError as e:
            out = e.code
        if self.verbose:
            sys.stdout.write("    %-28s %-15s seq %d  %s\n" % (out, device, p["chain"]["seq"], note))
        return out

    def enroll(self, device, member, roles, effective_in=0):
        body = {"op": "enroll", "member_id": member, "device_id": device, "key": self.key(device),
                "roles": roles, "effective_at": self.grove.log_size + effective_in}
        return self.submit("ash-laptop", self.packet("ash-laptop", "key", body), "enroll %s %s" % (device, roles))

    def quarantined(self, device):
        return self.grove.quarantined(self.key(device)) is not None


def decision(n):
    return {"question": "q%d" % n, "options": {"a": "yes", "b": "no"}, "chosen": "a", "decided_at": T0}


HAND_INTENT = {"hand": "hand:directory.example.invalid", "op": "set_field",
               "target": {"entity": "device", "key": "SN-0001", "field": "location"},
               "expect": "room-101", "to": "room-204"}


def honest_replay(g, cause, policy):
    """Return (ok, detail). The honest device is alder-laptop."""
    s = Sim(g, ["ash", "birch", "cedar"], 2)
    dev = "alder-laptop"
    if cause == "step10":
        s.enroll(dev, "m-alder", ["steward"])
        x = s.packet(dev, "intent", HAND_INTENT)
        first = s.submit(dev, x, "X: honest intent, approver pool still empty")
    else:
        s.enroll(dev, "m-alder", ["steward"], effective_in=2)
        x = s.packet(dev, "decision", decision(0))
        first = s.submit(dev, x, "X: honest packet sent before effective_at")
    if first in ("accept", "quarantine"):
        return False, "precondition changed: X was expected to be rejected, got " + first
    seq_x = x["chain"]["seq"]
    if cause == "step10":
        y = s.packet(dev, "decision", decision(1), seq=seq_x if policy == "reuse" else seq_x + 1)
        got_y = s.submit(dev, y, "Y: replacement (%s policy)" % policy)
        s.enroll("hazel-laptop", "m-hazel", ["approver"])
        s.enroll("juniper-laptop", "m-juniper", ["approver"])
    else:
        s.enroll("hazel-laptop", "m-hazel", ["approver"])
        y = s.packet(dev, "decision", decision(1), seq=seq_x if policy == "reuse" else seq_x + 1)
        got_y = s.submit(dev, y, "Y: replacement after effective_at (%s policy)" % policy)
    if got_y != "accept":
        return False, "replacement Y was not accepted under the %s policy (%s)" % (policy, got_y)
    replay = s.submit(dev, x, "REPLAY of rejected X by anyone who captured it")
    if replay == "quarantine" or s.quarantined(dev):
        return False, "replaying the rejected packet quarantined the honest device"
    if replay == "accept":
        return False, "the rejected packet was accepted after its replacement"
    nxt = s.submit(dev, s.packet(dev, "decision", decision(2)), "honest device keeps sending")
    if nxt != "accept":
        return False, "honest device cannot continue its chain (%s)" % nxt
    return True, "ok under the %s policy" % policy


def check_honest(g, cause, policies):
    details = []
    for pol in policies:
        sys.stdout.write("  [%s, garden=%s]\n" % (cause, pol))
        ok, detail = honest_replay(g, cause, pol)
        if ok:
            return True, detail
        details.append("%s: %s" % (pol, detail))
    return False, "; ".join(details)


def check_vectors(g, forest):
    """Replay every rejected entry of the shipped scenarios; none may quarantine."""
    bad, scenarios = [], 0
    for rel in (("v1.1", "12-role-binding.json"), ("v1.1", "13-match-epoch.json"),
                ("v1.2", "15-fork-quarantine.json")):
        path = os.path.join(forest, "conformance", rel[0], "vectors", rel[1])
        with open(path, "rb") as f:
            vec = json.loads(f.read().decode("utf-8"))
        for sc in vec["scenarios"]:
            scenarios += 1
            grove = g.Grove(sc["genesis"], vault=sc.get("vault"))
            rejected = []
            for i, e in enumerate(sc["entries"]):
                ent = {"packet": e["packet"]}
                if "disclosures" in e:
                    ent["disclosures"] = e["disclosures"]
                try:
                    grove.submit(copy.deepcopy(ent))
                except g.GPError:
                    rejected.append((i, ent))
            for i, ent in rejected:
                key = ent["packet"].get("issuer", {}).get("key")
                before = grove.quarantined(key) if isinstance(key, str) else None
                try:
                    rec = grove.submit(copy.deepcopy(ent))
                    forked = "fork" in rec["intake"]
                except g.GPError:
                    forked = False
                if forked and before is None:
                    bad.append("%s %s: replaying rejected entry #%d quarantines %s"
                               % (rel[1], sc["name"], i, sc["entries"][i]["signer"]))
    for b in bad:
        sys.stdout.write("    " + b + "\n")
    if bad:
        return False, "%d replay(s) of shipped rejected packets end in quarantine" % len(bad)
    return True, "%d scenarios swept" % scenarios


def check_liveness(g):
    try:
        s = Sim(g, ["ash", "birch"], 2)
    except g.GPError as e:
        return True, "a two-Keeper Grove can no longer be created (%s)" % e.code
    s.enroll("alder-laptop", "m-alder", ["steward"])
    first = s.packet("birch-laptop", "key", {"op": "enroll", "member_id": "m-hazel", "device_id": "hazel-laptop",
                                             "key": s.key("hazel-laptop"), "roles": ["steward"],
                                             "effective_at": s.grove.log_size})
    second = s.packet("birch-laptop", "key", {"op": "enroll", "member_id": "m-juniper", "device_id": "juniper-laptop",
                                              "key": s.key("juniper-laptop"), "roles": ["steward"],
                                              "effective_at": s.grove.log_size + 1})
    s.submit("birch-laptop", first, "Keeper birch signs at seq 0")
    forked = s.submit("birch-laptop", second, "Keeper birch signs a second packet at seq 0 (real equivocation)")
    if forked != "quarantine" or not s.quarantined("birch-laptop"):
        return False, "precondition changed: a real double-sign was expected to quarantine (%s)" % forked
    target = s.key("birch-laptop")
    clear_body = {"hand": "grove:config", "op": "clear_quarantine", "target": {"key": target}}
    proposer = "alder-laptop"
    c = s.packet(proposer, "intent", clear_body)
    if s.submit(proposer, c, "steward proposes clear_quarantine") != "accept":
        proposer = "ash-laptop"
        c = s.packet(proposer, "intent", clear_body)
        s.submit(proposer, c, "Keeper ash proposes clear_quarantine")
    for dev in ("ash-laptop", "birch-laptop"):
        if dev != proposer:
            s.submit(dev, s.packet(dev, "approval", {"intent": c["id"], "outcome": "approve"}),
                     "%s approves the clearance" % dev)
    k = s.packet("ash-laptop", "intent", {"hand": "grove:config", "op": "enroll_keeper",
                                          "target": {"member_id": "m-cedar", "device_id": "cedar-laptop",
                                                     "key": s.key("cedar-laptop"), "roles": ["keeper"]}})
    s.submit("ash-laptop", k, "Keeper ash proposes a third Keeper")
    s.submit("birch-laptop", s.packet("birch-laptop", "approval", {"intent": k["id"], "outcome": "approve"}),
             "the only other Keeper approves the grant")
    done = [v["op"] for v in s.grove.intents.values() if v["status"] != "open"]
    if not s.quarantined("birch-laptop") or done:
        return True, "governance still moves: " + (", ".join(done) or "quarantine cleared")
    return False, "quarantine cannot be cleared and no Keeper can be added: governance is frozen"


def main(argv):
    forest, policies = None, ["reuse", "burn"]
    for a in argv:
        if a.startswith("--forest="):
            forest = a.split("=", 1)[1]
        elif a in ("--garden=reuse", "--garden=burn"):
            policies = [a.split("=", 1)[1]]
        else:
            sys.stderr.write(__doc__)
            return 2
    root = find_forest(forest)
    if root is None:
        sys.stderr.write("cannot find %s; pass --forest=PATH\n" % MARKER)
        return 2
    sys.path.insert(0, os.path.join(root, "conformance", "v1.2", "python"))
    import gp_v12 as g  # noqa: E402

    checks = [
        ("vectors", lambda: check_vectors(g, root)),
        ("step10", lambda: check_honest(g, "step10", policies)),
        ("step6", lambda: check_honest(g, "step6", policies)),
        ("liveness", lambda: check_liveness(g)),
    ]
    failed = 0
    for name, fn in checks:
        sys.stdout.write("== %s\n" % name)
        ok, detail = fn()
        failed += 0 if ok else 1
        sys.stdout.write("%s %s :: %s\n" % ("ok  " if ok else "FAIL", name, detail))
    n = len(checks)
    sys.stdout.write("python %s: %s %d/%d invariants hold\n"
                     % (sys.version.split()[0], "PASS" if not failed else "FAIL", n - failed, n))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
