# SPDX-License-Identifier: Apache-2.0
"""Two-way cross-implementation check for the v1.2 Conformance Delta Pack.

usage: python cross_check_v12.py [--node=PATH_TO_NODE] [--rounds=N]

1. Runs both runners (Python and Node); each must pass 100% with the same
   number of checks, and their computed outputs (--emit) must be byte-identical.
2. Live AES-256-GCM, both directions, with fresh random keys, nonces, AAD and
   plaintexts (some keys and nonces forced to start with '-'): Python seals ->
   Node opens, Node seals -> Python opens, sealed bytes identical, tampering
   rejected identically. The same for gp-vault-v1 records.
3. Merkle, both directions, over random leaf sets: identical roots; Python
   proves -> Node verifies and the reverse, for inclusion and consistency
   proofs; tampered proofs rejected identically.
4. Every gp-pred-v1 vector case through both CLIs: identical bytes, equal to
   the vector.
5. Every vector packet signer re-signs through both CLIs; cross-verified.
6. Every CLI case of 16, 17, 18 through both CLIs: stdout bytes and exit codes
   match each other and the vector, contain no CR, and are valid UTF-8.
7. Regression (when ../v1.1 is present, as in the repository): the complete
   v1.1 cross-check runs against the v1.2 engines, proving v1.2 keeps every
   v1.1 result. Skipped, not failed, in a standalone unzip.
Exit 0 only when every check passes. Standard library only.
"""
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PY_CLI = [sys.executable, os.path.join(HERE, "python", "gp_v12_cli.py")]
sys.path.insert(0, os.path.join(HERE, "python"))
import gp_v12 as g  # noqa: E402

fails = []
count = [0]


def check(name, ok, detail=""):
    count[0] += 1
    if not ok:
        fails.append(name)
        sys.stdout.write("FAIL %s %s\n" % (name, detail))


def run(cmd, stdin=b""):
    p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout, p.stderr


def load(name):
    with open(os.path.join(HERE, "vectors", name), "rb") as f:
        return g.parse_json(f.read())


def dash(rng, n, force):
    while True:
        b = bytes(rng.getrandbits(8) for _ in range(n))
        if not force or g.b64e(b).startswith("-"):
            return b


def main(argv):
    node = os.environ.get("NODE") or shutil.which("node")
    rounds = 24
    for a in argv:
        if a.startswith("--node="):
            node = a.split("=", 1)[1]
        elif a.startswith("--rounds="):
            rounds = int(a.split("=", 1)[1])
        else:
            sys.stdout.write("unknown argument: %s\n" % a)
            return 2
    if not node:
        sys.stdout.write("node not found; pass --node=PATH or set NODE\n")
        return 2
    JS_CLI = [node, os.path.join(HERE, "js", "gp_v12_cli.mjs")]
    rc, ver, _ = run([node, "--version"])
    sys.stdout.write("python %s | node %s\n" % (sys.version.split()[0], ver.decode().strip()))
    clis = (("py", PY_CLI), ("node", JS_CLI))

    # 1. both runners, identical computed outputs
    tmp = tempfile.mkdtemp(prefix="gp-v12-")
    try:
        pe, ne = os.path.join(tmp, "py.json"), os.path.join(tmp, "node.json")
        rc1, o1, e1 = run([sys.executable, os.path.join(HERE, "python", "run_v12.py"), "--quiet", "--emit=" + pe])
        rc2, o2, e2 = run([node, os.path.join(HERE, "js", "run_v12.mjs"), "--quiet", "--emit=" + ne])
        sys.stdout.write(o1.decode("utf-8", "replace") + o2.decode("utf-8", "replace"))
        check("python runner 100% PASS", rc1 == 0, e1.decode("utf-8", "replace")[-400:])
        check("node runner 100% PASS", rc2 == 0, e2.decode("utf-8", "replace")[-400:])
        n1 = o1.decode().strip().split()[-2] if rc1 == 0 else "?"
        n2 = o2.decode().strip().split()[-2] if rc2 == 0 else "!"
        check("runners ran the same number of checks", n1 == n2, "%s vs %s" % (n1, n2))
        if rc1 == 0 and rc2 == 0:
            with open(pe, "rb") as f:
                a = g.parse_json(f.read())
            with open(ne, "rb") as f:
                b = g.parse_json(f.read())
            a.pop("impl", None)
            b.pop("impl", None)
            diff = [k + "/" + k2 for k in a for k2 in a[k] if g.jcs(a[k].get(k2)) != g.jcs(b.get(k, {}).get(k2))]
            check("emitted outputs byte-identical", g.jcs(a) == g.jcs(b), "differs: " + ", ".join(diff[:8]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    rng = random.SystemRandom()
    # 2. live AES-256-GCM both directions
    for i in range(rounds):
        force = i % 3 == 0
        k, n = dash(rng, 32, force), dash(rng, 12, force)
        aad = os.urandom(rng.choice([0, 1, 13, 16, 20, 64]))
        pt = os.urandom(rng.choice([0, 1, 15, 16, 17, 31, 64, 255, 300]))
        args = ["--key=" + g.b64e(k), "--nonce=" + g.b64e(n), "--aad=" + g.b64e(aad)]
        tag = "aead#%d(pt=%d,aad=%d%s)" % (i, len(pt), len(aad), ",dash" if force else "")
        r1, s_py, _ = run(PY_CLI + ["aead-seal"] + args, pt)
        r2, s_js, _ = run(JS_CLI + ["aead-seal"] + args, pt)
        check(tag + " seal exit 0", r1 == r2 == 0)
        check(tag + " py-sealed == node-sealed", s_py == s_js)
        check(tag + " matches in-process reference", s_py == g.b64e(g.aead_seal(k, n, aad, pt)).encode() + b"\n")
        r, o, _ = run(JS_CLI + ["aead-open"] + args, s_py)
        check(tag + " python seals -> node opens", r == 0 and o == pt)
        r, o, _ = run(PY_CLI + ["aead-open"] + args, s_js)
        check(tag + " node seals -> python opens", r == 0 and o == pt)
        raw = bytearray(g.b64d(s_py.strip().decode()))
        raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
        bad = g.b64e(bytes(raw)).encode() + b"\n"
        rp, op, _ = run(PY_CLI + ["aead-open"] + args, bad)
        rj, oj, _ = run(JS_CLI + ["aead-open"] + args, bad)
        check(tag + " tamper rejected identically", rp == rj == 1 and op == oj == b"E_VAULT_AUTH\n", repr(op + oj))
    for i in range(max(4, rounds // 3)):
        k, n = dash(rng, 32, i % 2 == 0), os.urandom(12)
        disc = g.make_disclosure(os.urandom(16), "value", "u-%04d" % rng.randrange(10000))
        grove, pid = "grove:sha256:" + os.urandom(32).hex(), "gp1:sha256:" + os.urandom(32).hex()
        args = ["--key=" + g.b64e(k), "--nonce=" + g.b64e(n), "--grove=" + grove, "--epoch=ep-%04d" % (i + 1),
                "--packet=" + pid, "--pointer=/body/value"]
        tag = "vault#%d" % i
        r1, rec_py, _ = run(PY_CLI + ["vault-seal"] + args, disc.encode() + b"\n")
        r2, rec_js, _ = run(JS_CLI + ["vault-seal"] + args, disc.encode() + b"\n")
        check(tag + " py record == node record", r1 == r2 == 0 and rec_py == rec_js)
        r, o, _ = run(JS_CLI + ["vault-open", "--key=" + g.b64e(k)], rec_py)
        check(tag + " python seals -> node opens", r == 0 and o == disc.encode() + b"\n")
        r, o, _ = run(PY_CLI + ["vault-open", "--key=" + g.b64e(k)], rec_js)
        check(tag + " node seals -> python opens", r == 0 and o == disc.encode() + b"\n")
        rec = json.loads(rec_py.decode())
        for field, val in (("epoch", "ep-9999"), ("pointer", "/body/owner"), ("grove", "grove:sha256:" + "0" * 64)):
            t = dict(rec)
            t[field] = val
            rp, op, _ = run(PY_CLI + ["vault-open", "--key=" + g.b64e(k)], g.jcs(t))
            rj, oj, _ = run(JS_CLI + ["vault-open", "--key=" + g.b64e(k)], g.jcs(t))
            check(tag + " wrong %s rejected identically" % field, op == oj == b"E_VAULT_AUTH\n" and rp == rj == 1)

    # 3. Merkle both directions
    for i in range(rounds):
        size = rng.choice([2, 3, 5, 8, 9, 16, 17, 31, 33, 40])
        leaves = [os.urandom(rng.randrange(0, 48)).hex() for _ in range(size)]
        lb = g.jcs(leaves)
        tag = "merkle#%d(n=%d)" % (i, size)
        r1, root_py, _ = run(PY_CLI + ["merkle-root"], lb)
        r2, root_js, _ = run(JS_CLI + ["merkle-root"], lb)
        root = root_py.strip().decode()
        check(tag + " roots identical", r1 == r2 == 0 and root_py == root_js)
        idx = rng.randrange(size)
        proofs = {}
        for nm, cli in clis:
            r, o, _ = run(cli + ["merkle-prove", "--index=%d" % idx], lb)
            proofs[nm] = o
        check(tag + " inclusion proofs identical", proofs["py"] == proofs["node"])
        for (pn, _), (vn, vcli) in ((clis[0], clis[1]), (clis[1], clis[0])):
            body = g.jcs({"leaf": leaves[idx], "proof": json.loads(proofs[pn].decode())})
            r, o, _ = run(vcli + ["merkle-verify", "--index=%d" % idx, "--size=%d" % size, "--root=" + root], body)
            check("%s %s proves -> %s verifies" % (tag, pn, vn), r == 0 and o == b"ok\n", repr(o))
        pr = json.loads(proofs["py"].decode())
        if pr:
            j = rng.randrange(len(pr))
            pr[j] = pr[j][:-1] + ("0" if pr[j][-1] != "0" else "1")
            body = g.jcs({"leaf": leaves[idx], "proof": pr})
            outs = [run(c + ["merkle-verify", "--index=%d" % idx, "--size=%d" % size, "--root=" + root], body)[:2]
                    for _, c in clis]
            check(tag + " tampered inclusion rejected identically",
                  outs[0] == outs[1] == (1, b"E_MERKLE_PROOF\n"), repr(outs))
        if size > 1:
            m = rng.randrange(1, size)
            r, root_m, _ = run(PY_CLI + ["merkle-root"], g.jcs(leaves[:m]))
            cps = {nm: run(cli + ["merkle-consistency", "--first=%d" % m], lb)[1] for nm, cli in clis}
            check(tag + " consistency proofs identical", cps["py"] == cps["node"])
            args = ["--first=%d" % m, "--second=%d" % size, "--root1=" + root_m.strip().decode(), "--root2=" + root]
            for (pn, _), (vn, vcli) in ((clis[0], clis[1]), (clis[1], clis[0])):
                r, o, _ = run(vcli + ["merkle-verify-consistency"] + args, cps[pn])
                check("%s consistency %d->%d %s proves -> %s verifies" % (tag, m, size, pn, vn), r == 0 and o == b"ok\n",
                      repr(o))
            split = list(leaves)
            split[-1] = os.urandom(8).hex()
            r, root_s, _ = run(PY_CLI + ["merkle-root"], g.jcs(split))
            if m < size and root_s != root_py:
                bad = args[:3] + ["--root2=" + root_s.strip().decode()]
                outs = [run(c + ["merkle-verify-consistency"] + bad, cps["py"])[:2] for _, c in clis]
                check(tag + " split view rejected identically", outs[0] == outs[1] == (1, b"E_MERKLE_PROOF\n"),
                      repr(outs))

    # 4. every predicate vector case through both CLIs
    v16 = load("16-predicates.json")
    for c in v16["cases"]:
        body = g.jcs({"predicate": c["predicate"], "tables": v16["tables"][c["tables"]]})
        rp, op, _ = run(PY_CLI + ["pred"], body)
        rj, oj, _ = run(JS_CLI + ["pred"], body)
        want = (c["expect"]["error"] + "\n").encode() if "error" in c["expect"] else g.jcs(c["expect"]) + b"\n"
        check("pred/%s py==node==vector" % c["name"], op == oj == want and rp == rj, repr(op[:80]))

    # 5. per-signer cross re-signing of vector packets
    for fname in ("15-fork-quarantine.json", "17-vault-aead.json"):
        v = load(fname)
        done = set()
        for s in v["scenarios"]:
            for e in s["entries"]:
                lab = e["signer"]
                if lab in done or not e.get("resign", True):
                    continue
                done.add(lab)
                sd = g.b64e(bytes.fromhex(v["keys"][lab]["seed_hex"]))
                pk = v["keys"][lab]["key"][len("ed25519:"):]
                body = g.jcs(e["packet"])
                ra, sa, _ = run(JS_CLI + ["sign", "--seed=" + sd], body)
                rb, sb, _ = run(PY_CLI + ["sign", "--seed=" + sd], body)
                check("%s %s node==py signature" % (fname, lab), ra == rb == 0 and sa == sb == body + b"\n")
                rc_, oc, _ = run(PY_CLI + ["verify", "--pub=" + pk], sa)
                rd, od, _ = run(JS_CLI + ["verify", "--pub=" + pk], sb)
                check("%s %s node->py verify" % (fname, lab), rc_ == 0, oc)
                check("%s %s py->node verify" % (fname, lab), rd == 0, od)

    # 6. every CLI case through both CLIs
    for fname in ("16-predicates.json", "17-vault-aead.json", "18-merkle-ring2.json"):
        for c in load(fname)["cli_cases"]:
            stdin = bytes.fromhex(c["stdin_hex"])
            rp, op, _ = run(PY_CLI + c["argv"], stdin)
            rj, oj, _ = run(JS_CLI + c["argv"], stdin)
            n = "%s/cli/%s" % (fname[:2], c["name"])
            check(n + " py==node bytes", op == oj, "%r vs %r" % (op[:80], oj[:80]))
            check(n + " py==node exit", rp == rj == c["expect_exit"], "%d %d" % (rp, rj))
            check(n + " matches vector", op.hex() == c["expect_stdout_hex"])
            check(n + " LF-only", b"\r" not in op and b"\r" not in oj)
            try:
                op.decode("utf-8")
                oj.decode("utf-8")
                ok = True
            except UnicodeDecodeError:
                ok = False
            check(n + " valid UTF-8", ok)

    # 7. v1.1 regression against the v1.2 engines (repository layout only)
    v11 = os.path.normpath(os.path.join(HERE, "..", "v1.1"))
    needed = ["cross_check_delta.py", "python/run_delta.py", "python/gp_cli.py", "js/run_delta.mjs", "js/gp_cli.mjs",
              "vectors/12-role-binding.json", "vectors/13-match-epoch.json", "vectors/14-cli-portability.json"]
    if all(os.path.isfile(os.path.join(v11, x)) for x in needed):
        tmp = tempfile.mkdtemp(prefix="gp-v11-on-v12-")
        try:
            for x in needed:
                os.makedirs(os.path.dirname(os.path.join(tmp, x)), exist_ok=True)
                shutil.copyfile(os.path.join(v11, x), os.path.join(tmp, x))
            shutil.copyfile(os.path.join(HERE, "python", "gp_v12.py"), os.path.join(tmp, "python", "gp_v12.py"))
            shutil.copyfile(os.path.join(HERE, "js", "gp_v12.mjs"), os.path.join(tmp, "js", "gp_v12.mjs"))
            with open(os.path.join(tmp, "python", "gp_core.py"), "wb") as f:
                f.write(b"# v1.1 name -> v1.2 engine\nimport sys\nimport gp_v12\nsys.modules[__name__] = gp_v12\n")
            with open(os.path.join(tmp, "js", "gp_core.mjs"), "wb") as f:
                f.write(b"// v1.1 name -> v1.2 engine\nexport * from './gp_v12.mjs';\n")
            r, o, e = run([sys.executable, os.path.join(tmp, "cross_check_delta.py"), "--node=" + node])
            last = o.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
            sys.stdout.write("v1.1 suite on v1.2 engines: %s\n" % last[0])
            check("v1.1 cross-check passes on the v1.2 engines", r == 0, (o + e).decode("utf-8", "replace")[-600:])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    else:
        sys.stdout.write("info: ../v1.1 not found (standalone unzip); v1.1 regression skipped\n")

    sys.stdout.write("cross-check: %s %d/%d\n" % ("PASS" if not fails else "FAIL", count[0] - len(fails), count[0]))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
