# SPDX-License-Identifier: Apache-2.0
"""Executes one conformance vector case and returns the actual result object.

The vector runner compares JCS(actual) with JCS(case["expect"]).
"""
import struct

from . import ed25519
from .codec import b64u_decode, es6_number, jcs, parse_json, parse_json_bytes
from .errors import GPError
from .guards import run_guards
from .ledger import match_tag, reconcile, verify_chain
from .packet import redact, sign_packet, sign_trace, try_verify, verify
from .render import check_citations, render


def _err(e):
    return {"error": e.code}


def run_case(c):
    op = c["op"]
    i = c.get("input", {})
    try:
        if op == "number":
            x = struct.unpack(">d", bytes.fromhex(i["bits"]))[0]
            return {"out": es6_number(x)}
        if op == "jcs":
            if "hex" in i:
                return {"out": jcs(parse_json_bytes(bytes.fromhex(i["hex"])))}
            return {"out": jcs(parse_json(i["text"]))}
        if op == "b64":
            return {"hex": b64u_decode(i["text"]).hex()}
        if op == "ed25519_sign":
            seed = bytes.fromhex(i["seed"])
            return {"pub": ed25519.public_key(seed).hex(),
                    "sig": ed25519.sign(seed, bytes.fromhex(i["msg"])).hex()}
        if op == "ed25519_verify":
            ed25519.verify(bytes.fromhex(i["pub"]), bytes.fromhex(i["msg"]), bytes.fromhex(i["sig"]))
            return {"ok": True}
        if op == "packet_sign":
            trace, _ = sign_trace(i["unsigned"], bytes.fromhex(i["seed"]))
            return trace
        if op == "verify":
            r = try_verify(i["packet"], i.get("disclosures"))
            r.pop("path", None)
            return r
        if op == "redact":
            u = dict(i["unsigned"])
            salts = [b64u_decode(s) for s in i["salts"]]
            body, ds = redact(u["body"], i["pointers"], salts=salts, decoys=list(i["decoys"]))
            u["body"] = body
            u["sd"] = {"alg": "sha-256"}
            return {"packet": sign_packet(u, bytes.fromhex(i["seed"])), "disclosures": ds}
        if op == "matchtag":
            return {"tag": match_tag(b64u_decode(i["key"]), i["path"], i["value"])}
        if op == "chain":
            ps = [verify(t)["packet"] for t in i["packets"]]
            r = verify_chain(ps)
            r.pop("quarantined", None)
            return r
        if op == "reconcile":
            return reconcile(i["log"], i["config"], i.get("store"))
        if op == "replay":
            hs = []
            for order in i["orders"]:
                hs.append(reconcile([i["log"][k] for k in order], i["config"])["state_hash"])
            return {"state_hashes": hs}
        if op == "erase_parity":
            r1 = reconcile(i["log"], i["config"], i["store"])
            r2 = reconcile(i["log"], i["config"], r1["store_after"])
            return {"state_hash_before": r1["state_hash"], "state_hash_after": r2["state_hash"],
                    "shredded": r1["shredded"], "store_after": r1["store_after"],
                    "reshredded": r2["shredded"]}
        if op == "sod":
            st = reconcile(i["log"], i["config"])["state"]
            return {"intents": st["intents"], "receipts": st["receipts"]}
        if op == "guards":
            return {"failed": run_guards(i["packet"], i["context"], i.get("disclosures"))["failed"]}
        if op == "render":
            ps = [verify(t)["packet"] for t in i["packets"]]
            return {"text": render(ps, i.get("disclosures"), i.get("reveal", False))}
        if op == "cite":
            return check_citations(i["text"], i["ids"])
        raise ValueError("unknown op " + op)
    except GPError as e:
        return _err(e)


def same(a, b):
    return jcs(a) == jcs(b)
