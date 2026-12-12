# SPDX-License-Identifier: Apache-2.0
"""Two-way cross-implementation check for the v1.1 Conformance Delta Pack.

usage: python cross_check_delta.py [--node=PATH_TO_NODE]

1. Runs both runners (Python and Node) and requires 100% PASS from each.
2. Requires byte-identical computed outputs (JCS of each runner's --emit).
3. CLI interop, both directions, using a '-'-prefixed seed and public key:
   Python signs -> Node verifies; Node signs -> Python verifies; and the
   two signed outputs must be byte-identical.
4. Every vector packet is re-signed by Node's CLI and verified by Python's
   CLI, and vice versa (one packet per distinct signer).
5. Every CLI case is run through BOTH CLIs; stdout bytes and exit codes must
   match each other and the vector, contain no CR, and be valid UTF-8.
Standard library only.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PY_CLI = [sys.executable, os.path.join(HERE, "python", "gp_cli.py")]
sys.path.insert(0, os.path.join(HERE, "python"))
import gp_core as g  # noqa: E402

fails = []
count = [0]


def check(name, ok, detail=""):
    count[0] += 1
    if not ok:
        fails.append(name)
        print("FAIL", name, detail)


def run(cmd, stdin=b""):
    p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout, p.stderr


def main(argv):
    node = os.environ.get("NODE") or shutil.which("node")
    for a in argv:
        if a.startswith("--node="):
            node = a.split("=", 1)[1]
    if not node:
        print("node not found; pass --node=PATH or set NODE")
        return 2
    js_cli = [node, os.path.join(HERE, "js", "gp_cli.mjs")]
    rc, ver, _ = run([node, "--version"])
    print("python", sys.version.split()[0], "| node", ver.decode().strip())

    tmp = tempfile.mkdtemp(prefix="gp-delta-")
    try:
        pe, ne = os.path.join(tmp, "py.json"), os.path.join(tmp, "node.json")
        rc1, o1, e1 = run([sys.executable, os.path.join(HERE, "python", "run_delta.py"), "--quiet", "--emit=" + pe])
        rc2, o2, e2 = run([node, os.path.join(HERE, "js", "run_delta.mjs"), "--quiet", "--emit=" + ne])
        sys.stdout.write(o1.decode() + o2.decode())
        check("python runner 100% PASS", rc1 == 0, e1.decode()[-400:])
        check("node runner 100% PASS", rc2 == 0, e2.decode()[-400:])
        with open(pe, "rb") as f:
            a = json.loads(f.read().decode("utf-8"))
        with open(ne, "rb") as f:
            b = json.loads(f.read().decode("utf-8"))
        a.pop("impl", None)
        b.pop("impl", None)
        diff = [k2 for k in a for k2 in a[k] if a[k].get(k2) != b.get(k, {}).get(k2)]
        check("emitted outputs byte-identical", g.jcs(a) == g.jcs(b), "differs: " + ", ".join(diff[:8]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    with open(os.path.join(HERE, "vectors", "14-cli-portability.json"), "rb") as f:
        v14 = json.loads(f.read().decode("utf-8"))
    seed, pub = v14["dash_seed_b64url"], v14["dash_pub_b64url"]
    check("seed and public key start with '-'", seed.startswith("-") and pub.startswith("-"))
    check("match key starts with -BM30", v14["dash_match_key"].startswith("-BM30"))
    unsigned = bytes.fromhex(next(c for c in v14["cli_cases"] if c["name"] == "sign-dash-seed")["stdin_hex"])

    # 3. two-way sign/verify through the CLIs with '-'-prefixed material
    r1, py_signed, _ = run(PY_CLI + ["sign", "--seed=" + seed], unsigned)
    r2, js_signed, _ = run(js_cli + ["sign", "--seed=" + seed], unsigned)
    check("py sign / node sign exit 0", r1 == 0 and r2 == 0)
    check("py-signed == node-signed (bytes)", py_signed == js_signed)
    r, out, _ = run(js_cli + ["verify", "--pub=" + pub], py_signed)
    check("python signs -> node verifies", r == 0 and out.startswith(b"ok gp1:sha256:"), out)
    r, out, _ = run(PY_CLI + ["verify", "--pub=" + pub], js_signed)
    check("node signs -> python verifies", r == 0 and out.startswith(b"ok gp1:sha256:"), out)
    tampered = json.loads(py_signed.decode("utf-8"))
    tampered["body"]["chosen"] = "c"
    tampered["id"] = g.packet_id(tampered)  # id fixed up, signature now stale
    tb = g.jcs(tampered)
    r, out_js, _ = run(js_cli + ["verify", "--pub=" + pub], tb)
    r2, out_py, _ = run(PY_CLI + ["verify", "--pub=" + pub], tb)
    check("tampered body rejected identically", out_js == out_py == b"E_SIG\n" and r == r2 == 1, out_js + out_py)

    # 4. per-signer cross re-signing of vector packets
    for fname in ("12-role-binding.json", "13-match-epoch.json"):
        with open(os.path.join(HERE, "vectors", fname), "rb") as f:
            v = json.loads(f.read().decode("utf-8"))
        done = set()
        for s in v["scenarios"]:
            for e in s["entries"]:
                lab = e["signer"]
                if lab in done or lab not in v["keys"] or "role" in e["packet"]["issuer"]:
                    continue  # role-spoof packets are rejected by schema on purpose
                done.add(lab)
                sd = g.b64e(bytes.fromhex(v["keys"][lab]["seed_hex"]))
                pk = v["keys"][lab]["key"][len("ed25519:"):]
                body = g.jcs(e["packet"])
                ra, sa, _ = run(js_cli + ["sign", "--seed=" + sd], body)
                rb, sb, _ = run(PY_CLI + ["sign", "--seed=" + sd], body)
                check("%s %s node==py signature" % (fname, lab), ra == rb == 0 and sa == sb)
                rc, oc, _ = run(PY_CLI + ["verify", "--pub=" + pk], sa)
                rd, od, _ = run(js_cli + ["verify", "--pub=" + pk], sb)
                check("%s %s node->py verify" % (fname, lab), rc == 0, oc)
                check("%s %s py->node verify" % (fname, lab), rd == 0, od)

    # 5. every CLI case through both CLIs
    for c in v14["cli_cases"]:
        stdin = bytes.fromhex(c["stdin_hex"])
        rp, op, ep = run(PY_CLI + c["argv"], stdin)
        rj, oj, ej = run(js_cli + c["argv"], stdin)
        n = "cli/" + c["name"]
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

    # informational: the two-token form is not required and is not relied on
    rp, _, _ = run(PY_CLI + ["tag", "--key", v14["dash_match_key"], "--path=/body/value"], b'"x"')
    rj, _, _ = run(js_cli + ["tag", "--key", v14["dash_match_key"], "--path=/body/value"], b'"x"')
    print("info: two-token '--key -BM30...' form exits python=%d node=%d (usage error; use --key=VALUE)" % (rp, rj))

    print("cross-check: %s %d/%d" % ("PASS" if not fails else "FAIL", count[0] - len(fails), count[0]))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
