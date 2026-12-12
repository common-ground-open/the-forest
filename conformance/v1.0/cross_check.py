#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-implementation interop check for grove-packet.v1 (no third-party installs).

Runs in BOTH directions with fresh random keys, salts and decoys each time:
  1. Producer (Python or Node CLI) signs and redacts a full scenario:
     pins with withheld captures, a contract + receipt, an erase intent with a
     match tag and two keeper approvals, unicode/number-heavy bodies, an
     extension kind with prototype-named members and a nested redaction.
  2. Consumer (the other CLI) verifies every packet + disclosure (same ids),
     runs export guards, renders gp-render-v1 and replays Reconcile.
  3. Both sides must agree byte-for-byte on: canonical packets, ids,
     verification results, guard results, render text, state_hash, shredded
     set, and post-erasure state_hash parity.
Also: deterministic Ed25519 signatures must be identical across both
implementations, and ES6 number formatting is fuzzed on random doubles.

Usage: python3 cross_check.py [--rounds N] [--fuzz N]
"""
import argparse
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "python"))
from grove_packet.codec import b64u_encode, jcs  # noqa: E402

NODE = os.environ.get("GP_NODE") or shutil.which("node")
IMPLS = {
    "python": [sys.executable, "-I", os.path.join(ROOT, "python", "gp.py")],
    "node": [NODE, os.path.join(ROOT, "js", "gp.mjs")],
}
FAILS = []
CHECKS = [0]


def call(impl, args, stdin=b"", ok_codes=(0,)):
    p = subprocess.run(IMPLS[impl] + args, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode not in ok_codes:
        raise SystemExit("%s %s failed (%d): %s %s" % (impl, args, p.returncode, p.stdout[:400], p.stderr[:800]))
    return p.stdout


def callj(impl, args, stdin=b"", ok_codes=(0,)):
    return json.loads(call(impl, args, stdin, ok_codes).decode("utf-8"))


def check(cond, what):
    CHECKS[0] += 1
    if not cond:
        FAILS.append(what)
        print("  MISMATCH: " + what)


def enc(v):
    return jcs(v).encode("utf-8")


class Producer(object):
    def __init__(self, impl, grove):
        self.impl = impl
        self.grove = grove
        self.heads = {}
        self.clock = 0
        self.actors = {}
        for name, role in [("steward-ash", "steward"), ("keeper-cedar", "keeper"), ("keeper-dogwood", "keeper"),
                           ("approver-fir", "approver"), ("verifier-hazel", "verifier")]:
            kg = callj(impl, ["keygen"])
            self.actors[name] = (role, kg["seed"], kg["key"])
        self.packets = []
        self.disclosures = {}
        self.unsigned = []

    def u(self, who, kind, body, refs=None, ring=0, ext=None, prov=None):
        role, seed, key = self.actors[who]
        seq, prev = self.heads.get(key, (-1, None))
        self.clock += 1
        u = {"gp": "grove-packet.v1", "kind": kind, "issuer": {"key": key, "role": role},
             "audience": {"grove": self.grove, "ring": ring},
             "issued_at": "2026-04-%02dT%02d:%02d:%02dZ" % (1 + self.clock // 1440, (self.clock // 60) % 24,
                                                          self.clock % 60, random.randint(0, 59)),
             "chain": {"seq": seq + 1, "prev": prev}, "body": body,
             "provenance": prov or {"authored_by": "human", "ai_assist": False, "gate": "none"}}
        if refs:
            u["refs"] = refs
        if ext:
            u["ext"] = ext
        return u

    def emit(self, who, kind, body, ptrs=(), **kw):
        role, seed, key = self.actors[who]
        u = self.u(who, kind, body, **kw)
        if ptrs:
            args = ["redact", "--seed", seed]
            for ptr in ptrs:
                args += ["--ptr", ptr]
            r = callj(self.impl, args, enc(u))
            p, ds = r["packet"], r["disclosures"]
            self.disclosures[p["id"]] = ds
        else:
            p = callj(self.impl, ["sign", "--seed", seed], enc(u))
            self.unsigned.append((u, seed, p))
        self.heads[key] = (u["chain"]["seq"], p["id"])
        self.packets.append(p)
        return p


def scenario(impl, match_key_b64):
    g = "interop-grove"
    P = Producer(impl, g)
    cap = "Reading %d at example.invalid: %s" % (random.randint(0, 10 ** 6), "\u00e9\u20ac\U0001F333")
    pin = P.emit("steward-ash", "pin", {"title": "Interop pin", "capture": cap, "captured_at": "2026-03-31T23:59:59Z"},
                 ptrs=["/capture"])
    P.emit("steward-ash", "pin", {"title": "Second pin", "capture": "Unrelated %f" % random.random()},
           ptrs=["/capture"])
    contract = P.emit("keeper-cedar", "evidence",
                      {"tier": "contract", "claim": "No local paths in exports.",
                       "predicate": "forall p: no-local-uris(p)", "method": "fuzzing"}, ptrs=["/method"])
    P.emit("verifier-hazel", "receipt", {"verdict": "survived_validation"},
           refs=[{"rel": "verifies", "id": contract["id"]}])
    tag = callj(impl, ["matchtag", "--key=" + match_key_b64, "--path=/body/capture"], enc(cap))["tag"]
    er = P.emit("steward-ash", "intent", {"action": "erase", "summary": "Erase interop capture.", "match_tags": [tag]})
    for k in ("keeper-cedar", "keeper-dogwood"):
        P.emit(k, "approval", {"decision": "approve"}, refs=[{"rel": "approves", "id": er["id"]}])
    nums = [random.choice([0.1 * random.randint(-10 ** 6, 10 ** 6), random.uniform(-1e30, 1e30),
                           struct.unpack(">d", os.urandom(8))[0], 1e21, 1e-7, 5e-324]) for _ in range(12)]
    nums = [x for x in nums if x == x and abs(x) != float("inf") and not (2 ** 53 <= abs(x) < 1e21)]
    P.emit("approver-fir", "decision",
           {"title": "Unicode \u00e9 \U0001F600 \uff21 \u0080 \u2028 \"q\" \\", "statement": "S", "status": "adopted"},
           ring=1, prov={"authored_by": "mixed", "ai_assist": True, "gate": "two_person"},
           ext={"x-interop": {"nums": nums, "\uff21": 1, "\U0001F600": 2, "z": None}})
    P.emit("steward-ash", "x-invalid.example/interop",
           {"__proto__": {"a": 1}, "constructor": "c", "toString": "t",
            "nested": {"site": "plot " + str(random.randint(1, 99)), "keep": [1, 2.5, True]}},
           ptrs=["/toString", "/nested/site"])
    return P


def run_direction(prod, cons, tmp):
    print("[%s signs & redacts -> %s verifies & replays]" % (prod, cons))
    mk = b64u_encode(os.urandom(32))
    P = scenario(prod, mk)
    texts = [jcs(p) for p in P.packets]
    # 1. verification with disclosures on both sides
    for p, t in zip(P.packets, texts):
        df = os.path.join(tmp, "d.json")
        with open(df, "wb") as fh:
            fh.write(enc(P.disclosures.get(p["id"], [])))
        rc = callj(cons, ["verify", "--disclosures", df], t.encode())
        rp = callj(prod, ["verify", "--disclosures", df], t.encode())
        check(rc.get("ok") is True and rc.get("id") == p["id"], "%s verify %s (%s)" % (cons, p["kind"], rc))
        check(jcs(rc) == jcs(rp), "verify output differs for %s" % p["kind"])
        g1 = callj(cons, ["guards", "--grove", "interop-grove", "--ring", str(p["audience"]["ring"]),
                          "--disclosures", df], t.encode(), ok_codes=(0, 1))
        g2 = callj(prod, ["guards", "--grove", "interop-grove", "--ring", str(p["audience"]["ring"]),
                          "--disclosures", df], t.encode(), ok_codes=(0, 1))
        check(g1["failed"] == g2["failed"], "guards differ for %s: %s vs %s" % (p["kind"], g1, g2))
    # 2. deterministic signing: the consumer re-signs the producer's unsigned packets
    for u, seed, p in P.unsigned:
        q = callj(cons, ["sign", "--seed", seed], enc(u))
        check(jcs(q) == jcs(p), "re-signing %s gives different bytes" % u["kind"])
    # 3. tamper detection on the consumer
    bad = json.loads(texts[0])
    bad["body"]["title"] += "!"
    r = callj(cons, ["verify"], enc(bad), ok_codes=(1,))
    check(r["error"] == "E_ID_MISMATCH", "tamper not detected: %s" % r)
    # 4. render
    df = os.path.join(tmp, "dm.json")
    with open(df, "wb") as fh:
        fh.write(enc(P.disclosures))
    for extra in ([], ["--reveal"]):
        r1 = call(cons, ["render", "--disclosures", df] + extra, enc(texts))
        r2 = call(prod, ["render", "--disclosures", df] + extra, enc(texts))
        check(r1 == r2, "render%s differs" % (" --reveal" if extra else ""))
    ids = os.path.join(tmp, "ids.json")
    with open(ids, "wb") as fh:
        fh.write(enc([p["id"] for p in P.packets]))
    cite_text = ("See %s and gp1:sha256:%s." % (P.packets[0]["id"], "0" * 64)).encode()
    check(callj(cons, ["cite", "--ids", ids], cite_text, ok_codes=(1,)) ==
          callj(prod, ["cite", "--ids", ids], cite_text, ok_codes=(1,)), "cite differs")
    # 5. replay + erasure parity, shuffled log with a resend
    log = texts + [texts[2]]
    random.shuffle(log)
    store = [{"packet_id": pid, "disclosure": d} for pid, ds in sorted(P.disclosures.items()) for d in ds]
    cfg, st = os.path.join(tmp, "cfg.json"), os.path.join(tmp, "store.json")
    with open(cfg, "wb") as fh:
        fh.write(enc({"grove": "interop-grove", "match_key": mk}))
    with open(st, "wb") as fh:
        fh.write(enc(store))
    rc = callj(cons, ["reconcile", "--config", cfg, "--store", st], enc(log))
    rp = callj(prod, ["reconcile", "--config", cfg, "--store", st], enc(texts))
    check(jcs(rc) == jcs(dict(rp, resends=rc["resends"])), "reconcile outputs differ")
    check(rc["resends"] == 1 and not rc["rejected"], "reconcile resend/rejected: %s %s" % (rc["resends"], rc["rejected"]))
    check(len(rc["shredded"]) == 1, "expected exactly one shredded disclosure, got %s" % rc["shredded"])
    with open(st, "wb") as fh:
        fh.write(enc(rc["store_after"]))
    rc2 = callj(cons, ["reconcile", "--config", cfg, "--store", st], enc(log))
    rp2 = callj(prod, ["reconcile", "--config", cfg, "--store", st], enc(list(reversed(texts))))
    check(rc2["state_hash"] == rc["state_hash"] == rp2["state_hash"], "post-erasure state_hash parity broken")
    check(rc2["shredded"] == [], "second erasure pass shredded again")
    print("  state_hash %s  (packets=%d, disclosures=%d, shredded=%d)"
          % (rc["state_hash"][:23] + "...", len(texts), len(store), len(rc["shredded"])))


def fuzz_numbers(n):
    print("[ES6 number formatting fuzz: %d random doubles]" % n)
    bits = []
    for i in range(n):
        if i % 3 == 0:
            b = os.urandom(8)
        elif i % 3 == 1:
            b = struct.pack(">d", random.uniform(-1, 1) * 10 ** random.randint(-30, 30))
        else:
            b = struct.pack(">d", float(random.randint(-2 ** 60, 2 ** 60)))
        x = struct.unpack(">d", b)[0]
        if x == x and abs(x) != float("inf"):
            bits.append(b.hex())
    a = callj("python", ["numbers"], json.dumps(bits).encode())
    b = callj("node", ["numbers"], json.dumps(bits).encode())
    bad = [(h, x, y) for h, x, y in zip(bits, a, b) if x != y]
    check(not bad, "number formatting differs: %s" % bad[:5])
    print("  %d/%d identical" % (len(bits) - len(bad), len(bits)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--fuzz", type=int, default=30000)
    a = ap.parse_args()
    if not NODE:
        raise SystemExit("node (>=18) not found on PATH")
    tmp = tempfile.mkdtemp(prefix="gp-xcheck-")
    try:
        for _ in range(a.rounds):
            run_direction("python", "node", tmp)
            run_direction("node", "python", tmp)
        fuzz_numbers(a.fuzz)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if FAILS:
        print("cross-check: FAILED %d of %d checks" % (len(FAILS), CHECKS[0]))
        return 1
    print("cross-check: %d/%d interop checks passed (both directions)" % (CHECKS[0], CHECKS[0]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
