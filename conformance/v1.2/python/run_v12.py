# SPDX-License-Identifier: Apache-2.0
"""Run the grove-packet v1.2 Conformance Delta vectors (15, 16, 17, 18) in Python.

usage: python run_v12.py [--vectors=DIR] [--emit=FILE] [--quiet] [--no-cli]
Exit 0 only when every check passes. Standard library only (3.9+).
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gp_v12 as g  # noqa: E402

FILES = ("15-fork-quarantine.json", "16-predicates.json", "17-vault-aead.json", "18-merkle-ring2.json")


class Runner:
    def __init__(self, quiet=False):
        self.n = 0
        self.fail = []
        self.quiet = quiet
        self.emit = {"impl": "python", "15": {}, "16": {}, "17": {}, "18": {}}

    def check(self, name, ok, detail=""):
        self.n += 1
        if not ok:
            self.fail.append(name + (" :: " + detail if detail else ""))
            if not self.quiet:
                sys.stdout.write("FAIL %s %s\n" % (name, detail))


def result(fn):
    """Run fn; map GPError to {"error": code}."""
    try:
        return fn()
    except g.GPError as e:
        return {"error": e.code}


def same(a, b):
    return g.jcs(a) == g.jcs(b)


def registry_view(gr):
    return {k: {"member_id": v["member_id"], "roles": v["roles"], "until": v["until"], "reason": v["reason"]}
            for k, v in gr.registry.items()}


def run_scenario(R, file, s, keys):
    tag = file + "/" + s["name"]
    grove = g.Grove(s["genesis"], vault=s.get("vault"))
    ex = s["expect"]
    cps = {c["log_size"]: c for c in ex["checkpoints"]}
    got, seen, recorded = [], {}, []
    for i, e in enumerate(s["entries"]):
        ent = {"packet": e["packet"]}
        if "disclosures" in e:
            ent["disclosures"] = e["disclosures"]
        ack = None
        try:
            rec = grove.submit(ent)
            code = "quarantine" if "fork" in rec["intake"] else "accept"
            recorded.append({"packet": e["packet"], "intake": rec["intake"]})
        except g.GPError as err:
            code, ack = err.code, err.ack
        got.append([code, ack])
        R.check("%s#%d %s" % (tag, i, e["note"]), code == e["expect"], "expected %s got %s" % (e["expect"], code))
        R.check("%s#%d ack" % (tag, i), ack == e.get("expect_ack"), "ack %r" % (ack,))
        if grove.log_size in cps:
            seen[str(grove.log_size)] = {"head": grove.head.hex(), "state_hash": grove.state_hash()}
        if e.get("resign", True):
            again = g.sign_packet(e["packet"], bytes.fromhex(keys[e["signer"]]["seed_hex"]))
            R.check("%s#%d resign" % (tag, i), same(again, e["packet"]))
    R.check(tag + " log_size", grove.log_size == ex["log_size"])
    R.check(tag + " head", grove.head.hex() == ex["head"])
    R.check(tag + " state_hash", grove.state_hash() == ex["state_hash"], "got " + grove.state_hash())
    R.check(tag + " registry", same(registry_view(grove), ex["registry"]))
    R.check(tag + " tainted", sorted(grove.tainted) == ex["tainted"])
    R.check(tag + " quarantine", same(grove.quarantine, ex["quarantine"]))
    R.check(tag + " recorded_log", same(recorded, ex["recorded_log"]))
    for c in ex["checkpoints"]:
        sn = seen.get(str(c["log_size"]), {})
        R.check("%s checkpoint@%d" % (tag, c["log_size"]),
                sn.get("head") == c["head"] and sn.get("state_hash") == c["state_hash"])
    # replay with no vault: annotations as recorded, every checkpoint reproduces
    rp = g.Grove(s["genesis"], mode="replay")
    rp_cp = {}
    for r in ex["recorded_log"]:
        code = result(lambda: rp.submit(r) and None) or "accept"
        R.check(tag + " replay accept", code == "accept", str(code))
        rp_cp[rp.log_size] = rp.state_hash()
    for c in ex["checkpoints"]:
        R.check("%s replay checkpoint@%d" % (tag, c["log_size"]), rp_cp.get(c["log_size"]) == c["state_hash"])
    R.check(tag + " replay final", rp.state_hash() == ex["state_hash"])
    em = {"outcomes": got, "head": grove.head.hex(), "state_hash": grove.state_hash(),
          "replay_state_hash": rp.state_hash(), "checkpoints": seen, "quarantine": grove.quarantine,
          "registry": registry_view(grove)}
    R.emit[file][s["name"]] = em
    return grove, em


def run15(R, v):
    by = {}
    for s in v["scenarios"]:
        grove, em = run_scenario(R, "15", s, v["keys"])
        by[s["name"]] = em
        if "fork_proof" in s:
            out = result(lambda: {"ids": g.verify_fork_proof(s["fork_proof"])})
            R.check("15/%s fork_proof" % s["name"], out == {"ids": s["expect"]["fork_proof_ids"]}, str(out))
            R.emit["15"][s["name"] + "/fork_proof"] = out
    for c in v["fork_proofs"]:
        out = result(lambda: {"ids": g.verify_fork_proof(c["proof"])})
        R.check("15/fork_proof/" + c["name"], out == c["expect"], str(out))
        R.emit["15"]["fork_proof/" + c["name"]] = out
    for pr in v["replica_pairs"]:
        eq = same(by[pr["a"]]["quarantine"], by[pr["b"]]["quarantine"])
        R.check("15/replicas %s~%s" % (pr["a"], pr["b"]), eq == pr["same_quarantine"] and eq)


def run_cli_cases(R, file, cases, cli):
    if not cli:
        return
    path = os.path.join(HERE, "gp_v12_cli.py")
    for c in cases:
        pr = subprocess.run([sys.executable, path] + c["argv"], input=bytes.fromhex(c["stdin_hex"]),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        n = "%s/cli/%s" % (file, c["name"])
        R.check(n + " exit", pr.returncode == c["expect_exit"], "exit %d %r" % (pr.returncode, pr.stderr[-160:]))
        R.check(n + " bytes", pr.stdout.hex() == c["expect_stdout_hex"], repr(pr.stdout[:100]))
        R.check(n + " lf-only", b"\r" not in pr.stdout)
        R.emit[file]["cli/" + c["name"]] = {"exit": pr.returncode, "stdout_hex": pr.stdout.hex()}


def run16(R, v, cli):
    T = v["tables"]
    for c in v["cases"]:
        out = result(lambda: g.eval_predicate(c["predicate"], T[c["tables"]]))
        R.check("16/" + c["name"], same(out, c["expect"]), json.dumps(out)[:200])
        R.emit["16"][c["name"]] = out
    for c in v["tier_cases"]:
        out = result(lambda: g.claim_status(c["contract"], T[c["tables"]], c["receipts"]))
        R.check("16/tier/" + c["name"], same(out, c["expect"]), json.dumps(out))
        R.emit["16"]["tier/" + c["name"]] = out
    for c in v["decimal_cases"]:
        d = g.dec_parse(c["s"])
        out = None if d is None else g.dec_str(d)
        R.check("16/decimal/" + json.dumps(c["s"]), out == c["canonical"], str(out))
        R.emit["16"]["decimal/" + c["s"]] = out
    for c in v["decimal_sums"]:
        out = g.dec_str(g.dec_parse(c["a"]) + g.dec_parse(c["b"]))
        R.check("16/decimal-sum/%s+%s" % (c["a"], c["b"]), out == c["sum"], out)
        R.emit["16"]["sum/%s+%s" % (c["a"], c["b"])] = out
    run_cli_cases(R, "16", v["cli_cases"], cli)


def run17(R, v, cli):
    E = R.emit["17"]
    for c in v["gcm_kat"]:
        k, iv, a, p = (bytes.fromhex(c[x]) for x in ("key", "iv", "aad", "pt"))
        ct, tg = g.gcm_encrypt(k, iv, a, p)
        R.check("17/kat/" + c["name"], ct.hex() == c["ct"] and tg.hex() == c["tag"])
        out = {"ct": ct.hex(), "tag": tg.hex()}
        pt = result(lambda: g.gcm_decrypt(k, iv, a, ct, tg).hex())
        R.check("17/kat/%s decrypt" % c["name"], pt == c["pt"])
        if len(iv) == 12:
            R.check("17/kat/%s aead" % c["name"], g.aead_seal(k, iv, a, p).hex() == c["ct"] + c["tag"])
        else:
            out["aead"] = result(lambda: g.aead_seal(k, iv, a, p).hex())
            R.check("17/kat/%s aead rejects iv" % c["name"], out["aead"] == {"error": "E_VAULT_NONCE"})
        E["kat/" + c["name"]] = out
    for c in v["gcm_decrypt_kat"]:
        k, iv, a, ct, tg = (bytes.fromhex(c[x]) for x in ("key", "iv", "aad", "ct", "tag"))
        out = result(lambda: {"pt": g.gcm_decrypt(k, iv, a, ct, tg).hex()})
        R.check("17/dkat/" + c["name"], out == c["expect"], str(out))
        E["dkat/" + c["name"]] = out
    for c in v["aead_cases"]:
        k, n, a, d = (bytes.fromhex(c[x]) for x in ("key", "nonce", "aad", "data"))
        if c["op"] == "seal":
            out = result(lambda: {"sealed": g.aead_seal(k, n, a, d).hex()})
        else:
            out = result(lambda: {"pt": g.aead_open(k, n, a, d).hex()})
        R.check("17/aead/" + c["name"], out == c["expect"], str(out))
        E["aead/" + c["name"]] = out
    for c in v["vault_records"]:
        rec = g.vault_seal_record(g.b64d(c["key"]), g.b64d(c["nonce"]), c["grove"], c["epoch"], c["packet"],
                                  c["pointer"], c["disclosure"])
        aad = g.vault_aad(c["grove"], c["epoch"], c["packet"], c["pointer"], g.disclosure_digest(c["disclosure"]))
        R.check("17/record/" + c["name"], same(rec, c["expect"]))
        R.check("17/record/%s aad" % c["name"], aad.hex() == c["aad_hex"])
        E["record/" + c["name"]] = {"record": rec, "aad_hex": aad.hex()}
    for c in v["open_cases"]:
        out = result(lambda: {"disclosure": g.vault_open_record(c["record"], c["key"])})
        R.check("17/open/" + c["name"], out == c["expect"], str(out))
        E["open/" + c["name"]] = out
    for c in v["uniqueness_cases"]:
        out = result(lambda: g.vault_check_unique(c["records"], c["data_keys"], c["new_record"],
                                                  g.b64d(c["new_key"])) or {"ok": True})
        R.check("17/unique/" + c["name"], out == c["expect"], str(out))
        E["unique/" + c["name"]] = out
    for s in v["scenarios"]:
        grove, em = run_scenario(R, "17", s, v["keys"])
        ex, tag, va = s["expect"], "17/" + s["name"], grove.vault
        R.check(tag + " vault records", same(va["records"], ex["vault_records"]))
        R.check(tag + " data keys after", sorted(va["data_keys"]) == ex["vault_data_keys_after"])
        R.check(tag + " match keys after", sorted(va["match_keys"]) == ex["match_keys_after"])
        nonces = [r["nonce"] for r in va["records"].values()]
        R.check(tag + " nonces unique", len(set(nonces)) == len(nonces))
        for d in ex["erased"]:
            R.check(tag + " erased", grove.erasable[d]["status"] == "erased" and d not in va["data_keys"]
                    and d in va["records"])
        opened = {}
        for d, want in ex["open_after"].items():
            opened[d] = result(lambda: {"disclosure": g.vault_open_record(va["records"][d], va["data_keys"].get(d))})
            R.check(tag + " open after erase", opened[d] == want, str(opened[d]))
        for d, want in ex["open_before_erase"].items():
            got = result(lambda: {"disclosure": g.vault_open_record(va["records"][d],
                                                                    ex["vault_data_keys_before_erase"][d])})
            R.check(tag + " open before erase", got == want, str(got))
        # the same packets through a plaintext test vault give the same state: the vault is outside state
        pl = g.Grove(s["genesis"], vault={"match_keys": s["vault"]["match_keys"], "data": {}})
        for e in s["entries"]:
            en = {"packet": e["packet"]}
            if "disclosures" in e:
                en["disclosures"] = e["disclosures"]
            result(lambda: pl.submit(en))
        R.check(tag + " plaintext-vault parity", pl.state_hash() == ex["plaintext_vault_state_hash"]
                == grove.state_hash())
        em.update({"vault_records": va["records"], "open_after": opened, "plaintext_state_hash": pl.state_hash()})
    run_cli_cases(R, "17", v["cli_cases"], cli)


def run18(R, v, cli):
    E = R.emit["18"]
    leaves = [bytes.fromhex(x) for x in v["leaves_hex"]]
    for n, root in v["roots"].items():
        got = g.mth(leaves[:int(n)]).hex()
        R.check("18/root/%s" % n, got == root, got)
        E["root/" + n] = got
    for c in v["inclusion_cases"]:
        out = result(lambda: g.verify_inclusion(c["leaf"], c["index"], c["size"], c["proof"], c["root"])
                     or {"ok": True})
        R.check("18/inclusion/" + c["name"], out == c["expect"], str(out))
        E["inclusion/" + c["name"]] = out
        if c["name"].startswith("valid/"):
            pr = [h.hex() for h in g.inclusion_path(c["index"], leaves[:c["size"]])]
            R.check("18/inclusion/%s path" % c["name"], pr == c["proof"])
    for c in v["consistency_cases"]:
        out = result(lambda: g.verify_consistency(c["first"], c["second"], c["root1"], c["root2"], c["proof"])
                     or {"ok": True})
        R.check("18/consistency/" + c["name"], out == c["expect"], str(out))
        E["consistency/" + c["name"]] = out
        if c["name"].startswith("valid/"):
            pr = [h.hex() for h in g.consistency_path(c["first"], leaves[:c["second"]])]
            R.check("18/consistency/%s path" % c["name"], pr == c["proof"])
    sp = v["second_preimage"]
    honest = [bytes.fromhex(x) for x in sp["leaves_hex"]]
    forged = [bytes.fromhex(x) for x in sp["forged_leaves_hex"]]
    R.check("18/second-preimage rfc9162", (g.mth(forged) == g.mth(honest)) == sp["rfc9162_root_equal"])
    # the hazard: hashing leaves and nodes the same way lets a node pose as a leaf
    import hashlib

    def naive(ls):
        if len(ls) == 1:
            return hashlib.sha256(ls[0]).digest()
        k = g._k(len(ls))
        return hashlib.sha256(naive(ls[:k]) + naive(ls[k:])).digest()
    R.check("18/second-preimage naive", (naive(forged) == naive(honest)) == sp["naive_root_equal"])
    # Ring 2 log: replay, then verify every checkpoint at its size
    r2 = v["ring2"]
    rp = g.Grove(r2["genesis"], mode="replay")
    by_size = {}
    for c in r2["checkpoints"]:
        by_size.setdefault(c["envelope"]["checkpoint"]["log_size"], []).append(c)
    snaps = {}

    def check_cps():
        for c in by_size.get(rp.log_size, []):
            code = "accept"
            try:
                g.verify_checkpoint(c["envelope"], rp)
            except g.GPError as e:
                code = e.code
            R.check("18/checkpoint/" + c["name"], code == c["expect"], code)
            E["checkpoint/" + c["name"]] = code
        if rp.log_size == 7:
            for c in r2["equivocation_cases"]:
                out = result(lambda: g.checkpoint_equivocation(c["a"], c["b"], rp))
                R.check("18/equivocation/" + c["name"], out == c["expect"], str(out))
                E["equivocation/" + c["name"]] = out
        snaps[rp.log_size] = rp.merkle_root().hex()
    check_cps()
    for r in r2["recorded_log"]:
        code = result(lambda: rp.submit(r) and None) or "accept"
        R.check("18/ring2 replay accept", code == "accept", str(code))
        check_cps()
    fin = {"head": rp.head.hex(), "root": rp.merkle_root().hex(), "state_hash": rp.state_hash()}
    R.check("18/ring2 final", rp.log_size == r2["log_size"] and fin == r2["final"])
    E["ring2/final"] = fin
    for c in r2["checkpoint_consistency"]:
        m, n = c["first"], c["second"]
        pr = [h.hex() for h in g.consistency_path(m, rp.entries[:n])]
        R.check("18/ring2/consistency %d-%d path" % (m, n), pr == c["proof"])
        out = result(lambda: g.verify_consistency(m, n, snaps[m], snaps[n], c["proof"]) or {"ok": True})
        R.check("18/ring2/consistency %d-%d" % (m, n), out == {"ok": True}, str(out))
    for c in r2["entry_inclusion"]:
        i = c["index"]
        pr = [h.hex() for h in g.inclusion_path(i, rp.entries)]
        ok = result(lambda: g.verify_inclusion(rp.entries[i].hex(), i, rp.log_size, c["proof"], fin["root"])
                    or {"ok": True})
        R.check("18/ring2/inclusion %d" % i, pr == c["proof"] and ok == {"ok": True}, str(ok))
    r1 = v["ring1_checkpoint"]
    gr1 = g.Grove(r1["genesis"], mode="replay")
    code = result(lambda: g.verify_checkpoint(r1["envelope"], gr1) and "accept")
    code = code["error"] if isinstance(code, dict) else code
    R.check("18/ring1 checkpoint", code == r1["expect"], str(code))
    E["ring1"] = code
    run_cli_cases(R, "18", v["cli_cases"], cli)


def main(argv):
    vdir = os.path.join(HERE, "..", "vectors")
    emit, quiet, cli = None, False, True
    for a in argv:
        if a.startswith("--vectors="):
            vdir = a.split("=", 1)[1]
        elif a.startswith("--emit="):
            emit = a.split("=", 1)[1]
        elif a == "--quiet":
            quiet = True
        elif a == "--no-cli":
            cli = False
        else:
            sys.stderr.write("unknown argument: %s\n" % a)
            return 2
    R = Runner(quiet)
    vecs = {}
    for name in FILES:
        with open(os.path.join(vdir, name), "rb") as f:
            vecs[name[:2]] = g.parse_json(f.read())
    run15(R, vecs["15"])
    run16(R, vecs["16"], cli)
    run17(R, vecs["17"], cli)
    run18(R, vecs["18"], cli)
    if emit:
        with open(emit, "wb") as f:
            f.write(g.jcs(R.emit) + b"\n")
    if R.fail and quiet:
        for x in R.fail[:20]:
            sys.stdout.write("FAIL %s\n" % x)
    status = "PASS" if not R.fail else "FAIL"
    sys.stdout.buffer.write(("python %s: %s %d/%d checks\n" % (sys.version.split()[0], status,
                                                              R.n - len(R.fail), R.n)).encode("ascii"))
    return 0 if not R.fail else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
