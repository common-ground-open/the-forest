# SPDX-License-Identifier: Apache-2.0
"""Run the grove-packet v1.1 Conformance Delta vectors (12, 13, 14) in Python.

usage: python run_delta.py [--vectors=DIR] [--emit=FILE] [--quiet]
Exit 0 when every check passes. Standard library only (3.9+).
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gp_core as g  # noqa: E402


class Runner:
    def __init__(self, quiet=False):
        self.n = 0
        self.fail = []
        self.quiet = quiet
        self.emit = {"impl": "python", "12": {}, "13": {}, "14": {}}

    def check(self, name, ok, detail=""):
        self.n += 1
        if not ok:
            self.fail.append(name + (" :: " + detail if detail else ""))
            if not self.quiet:
                print("FAIL", name, detail)


def outcome(fn):
    try:
        fn()
        return "accept"
    except g.GPError as e:
        return e.code


def last_tag(recorded, digest):
    """Latest match tag recorded for a digest (initial tag or re-tag on rotation)."""
    t = None
    for r in recorded:
        for x in r["intake"].get("tags", []) + r["intake"].get("retag", []):
            if x["digest"] == digest:
                t = x["tag"]
    return t


def run_scenario(R, file, s, keys):
    tag = file + "/" + s["name"]
    grove = g.Grove(s["genesis"], vault=s.get("vault"))
    got = []
    cps = {c["log_size"]: c for c in s["expect"].get("checkpoints", [])}
    cp_seen = {}
    recorded = []
    for i, e in enumerate(s["entries"]):
        ent = {"packet": e["packet"]}
        if "disclosures" in e:
            ent["disclosures"] = e["disclosures"]
        res = {}

        def go():
            res["rec"] = grove.submit(ent)
        code = outcome(go)
        got.append(code)
        R.check("%s#%d %s" % (tag, i, e["note"]), code == e["expect"], "expected %s got %s" % (e["expect"], code))
        if code == "accept":
            recorded.append({"packet": e["packet"], "intake": res["rec"]["intake"]})
        if grove.log_size in cps:
            cp_seen[str(grove.log_size)] = {"head": grove.head.hex(), "state_hash": grove.state_hash()}
        # deterministic re-signing from the test seed reproduces the exact packet
        if e["signer"] in keys:
            seed = bytes.fromhex(keys[e["signer"]]["seed_hex"])
            again = g.sign_packet(e["packet"], seed)
            R.check("%s#%d resign" % (tag, i), g.jcs(again) == g.jcs(e["packet"]))
    ex = s["expect"]
    R.check(tag + " log_size", grove.log_size == ex["log_size"])
    R.check(tag + " head", grove.head.hex() == ex["head"])
    R.check(tag + " state_hash", grove.state_hash() == ex["state_hash"],
            "got " + grove.state_hash())
    R.check(tag + " tainted", sorted(grove.tainted) == ex["tainted"])
    reg = {k: {"member_id": v["member_id"], "roles": v["roles"], "until": v["until"], "reason": v["reason"]}
           for k, v in grove.registry.items()}
    R.check(tag + " registry", reg == ex["registry"])
    em = {"outcomes": got, "state_hash": grove.state_hash(), "head": grove.head.hex(), "checkpoints": cp_seen}
    if "checkpoints" in ex:
        for c in ex["checkpoints"]:
            seen = cp_seen.get(str(c["log_size"]), {})
            R.check("%s checkpoint@%d" % (tag, c["log_size"]),
                    seen.get("state_hash") == c["state_hash"] and seen.get("head") == c["head"])
        R.check(tag + " recorded_log", g.jcs(recorded) == g.jcs(ex["recorded_log"]))
        va = {"match_keys": sorted(grove.vault["match_keys"]), "data": sorted(grove.vault["data"])}
        R.check(tag + " vault_after", va == ex["vault_after"], str(va))
        for a, b in ex["equal_tags"]:
            ta, tb = last_tag(recorded, a), last_tag(recorded, b)
            R.check(tag + " equal_tags", ta is not None and ta == tb)
        for d in ex["erased"]:
            R.check(tag + " erased", grove.erasable[d]["status"] == "erased" and d not in grove.vault["data"])
        # replay from the recorded log with no vault: every checkpoint reproduces
        rp = g.Grove(s["genesis"], mode="replay")
        rp_cp = {}
        for r in ex["recorded_log"]:
            code = outcome(lambda: rp.submit(r))
            R.check(tag + " replay accept", code == "accept", code)
            rp_cp[rp.log_size] = rp.state_hash()
        for c in ex["checkpoints"]:
            R.check("%s replay checkpoint@%d" % (tag, c["log_size"]), rp_cp.get(c["log_size"]) == c["state_hash"])
        R.check(tag + " replay final", rp.state_hash() == ex["state_hash"])
        em["replay_state_hash"] = rp.state_hash()
        em["vault_after"] = va
    R.emit[file][s["name"]] = em


def run12(R, v):
    for c in v["genesis_cases"]:
        code = outcome(lambda: g.Grove(c["genesis"], vault={"match_keys": {}, "data": {}}, mode="replay"))
        R.check("12/genesis/" + c["name"], code == c["expect"], code)
        R.emit["12"]["genesis/" + c["name"]] = code
    for s in v["scenarios"]:
        run_scenario(R, "12", s, v["keys"])


def run13(R, v):
    for t in v["tag_cases"]:
        try:
            key = g.b64d(t["key"])
            out = {"tag": g.match_tag(key, t["path"], t["value"]),
                   "frame_hex": g.match_frame(t["path"], t["value"]).hex()}
        except g.GPError as e:
            out = {"error": e.code}
        R.check("13/tag/" + t["name"], out == t["expect"], str(out))
        R.emit["13"]["tag/" + t["name"]] = out
    by = {t["name"]: t for t in v["tag_cases"]}
    for pr in v["tag_pairs"]:
        a, b = by[pr["a"]], by[pr["b"]]
        naive = (a["path"].encode() + g.jcs(a["value"])) == (b["path"].encode() + g.jcs(b["value"]))
        R.check("13/pair/%s~%s naive" % (pr["a"], pr["b"]), naive == pr["naive_concat_equal"])
        ka = g.match_tag(g.b64d(a["key"]), a["path"], a["value"])
        kb = g.match_tag(g.b64d(b["key"]), b["path"], b["value"])
        R.check("13/pair/%s~%s framed" % (pr["a"], pr["b"]), (ka == kb) == pr["tags_equal"])
    for c in v["commits"]:
        got = g.epoch_commit(c["epoch"], g.b64d(c["key"]))
        R.check("13/commit/" + c["epoch"], got == c["commit"])
        R.emit["13"]["commit/" + c["epoch"]] = got
    for c in v["genesis_vault_cases"]:
        code = outcome(lambda: g.Grove(v["genesis"], vault=c["vault"]))
        R.check("13/genesis_vault/" + c["name"], code == c["expect"], code)
        R.emit["13"]["genesis_vault/" + c["name"]] = code
    for s in v["scenarios"]:
        run_scenario(R, "13", s, v["keys"])


def run14(R, v, vdir, cli=True):
    for w in v["wire_cases"]:
        k, inp = w["kind"], w["input"]
        try:
            if k == "json":
                out = {"jcs_hex": g.jcs(g.parse_json(bytes.fromhex(inp["hex"]))).hex()}
            elif k == "b64url":
                out = {"hex": g.b64d(inp["s"]).hex()}
            elif k == "time":
                g.check_time(inp["s"])
                out = {"ok": True}
            elif k == "ed25519":
                g.ed_verify(bytes.fromhex(inp["pub_hex"]), bytes.fromhex(inp["msg_hex"]), bytes.fromhex(inp["sig_hex"]))
                out = {"ok": True}
            elif k == "packet":
                p = g.validate_value(inp["packet"])
                g.check_schema(p)
                g.verify_packet_crypto(p)
                out = {"ok": True}
            else:
                out = {"error": "unknown kind"}
        except g.GPError as e:
            out = {"error": e.code}
        R.check("14/wire/%s/%s" % (k, w["name"]), out == w["expect"], str(out))
        R.emit["14"]["wire/%s/%s" % (k, w["name"])] = out
    if not cli:
        return
    cli_path = os.path.join(HERE, "gp_cli.py")
    for c in v["cli_cases"]:
        pr = subprocess.run([sys.executable, cli_path] + c["argv"], input=bytes.fromhex(c["stdin_hex"]),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out = pr.stdout
        R.check("14/cli/" + c["name"] + " exit", pr.returncode == c["expect_exit"],
                "exit %d stderr %r" % (pr.returncode, pr.stderr[-200:]))
        R.check("14/cli/" + c["name"] + " bytes", out.hex() == c["expect_stdout_hex"], repr(out[:120]))
        R.check("14/cli/" + c["name"] + " lf-only", b"\r" not in out)
        R.emit["14"]["cli/" + c["name"]] = {"exit": pr.returncode, "stdout_hex": out.hex()}


def main(argv):
    vdir = os.path.join(HERE, "..", "vectors")
    emit = None
    quiet = False
    cli = True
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

    def load(n):
        with open(os.path.join(vdir, n), "rb") as f:
            return json.loads(f.read().decode("utf-8"))
    run12(R, load("12-role-binding.json"))
    run13(R, load("13-match-epoch.json"))
    run14(R, load("14-cli-portability.json"), vdir, cli)
    if emit:
        with open(emit, "wb") as f:
            f.write(g.jcs(R.emit) + b"\n")
    status = "PASS" if not R.fail else "FAIL"
    sys.stdout.write("python %s: %s %d/%d checks\n" % (sys.version.split()[0], status, R.n - len(R.fail), R.n))
    return 0 if not R.fail else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
