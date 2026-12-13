# SPDX-License-Identifier: Apache-2.0
"""Regression check: a survived_validation receipt whose own probe reported
findings must not move a claim to "holding".

usage: python3 check_claim_status.py [--forest=PATH] [--node=PATH | --no-node]

Runs claim_status() in conformance/v1.2/python/gp_v12.py and, when Node is
available, claimStatus() in conformance/v1.2/js/gp_v12.mjs with the same cases.
Python 3.9+ standard library and Node 18+ built-ins only.
Exit 0 when every case holds, 1 when at least one is violated, 2 on usage error.

A "bug" case passes when the status is anything but "holding", or when the
receipt is rejected with a protocol error. A "control" case pins behaviour the
v1.2 vectors already rely on, so a fix cannot quietly break it.
"""
import json
import os
import shutil
import subprocess
import sys

MARKER = os.path.join("conformance", "v1.2", "python", "gp_v12.py")

# One closed-world entity whose only record has an owner: the contract's own
# predicate passes, so nothing but the receipts decides the status.
TABLES = {
    "pack": {"entities": {"device": {"closed_world": True, "keys": ["SN-1"]}}},
    "observations": [{"entity": "device", "key": "SN-1", "field": "owner", "source": "hr",
                      "log_index": 1, "value": "u-1"}],
}


def contract(max_findings=0):
    p = {"lang": "gp-pred-v1", "detector": "missing_record", "params": {"entity": "device", "field": "owner"}}
    if max_findings:
        p["max_findings"] = max_findings
    return p


def survived(world, findings):
    return {"verdict": "survived_validation", "probe": {"world": world, "findings": findings}}


FALSIFIED = {"verdict": "falsified_in_validation", "probe": None}

# (kind, name, max_findings, receipts, expected status for controls)
CASES = [
    ("bug", "open-world probe with 7 findings", 0, [survived("open", 7)], None),
    ("bug", "closed-world probe with 1 finding", 0, [survived("closed", 1)], None),
    ("bug", "falsified, then a 'survival' whose probe found 99", 0, [FALSIFIED, survived("closed", 99)], None),
    ("bug", "probe findings above the contract's max_findings", 2, [survived("closed", 3)], None),
    ("control", "closed-world probe with 0 findings", 0, [survived("closed", 0)], "holding"),
    ("control", "open-world probe with 0 findings cannot establish holding", 0, [survived("open", 0)], "untested"),
    ("control", "falsified, then a clean closed-world probe restores", 0, [FALSIFIED, survived("closed", 0)], "holding"),
    ("control", "probe findings within max_findings", 2, [survived("closed", 2)], "holding"),
]

NODE_SNIPPET = r"""
import { pathToFileURL } from 'node:url';
import fs from 'node:fs';
const { mod, tables, cases } = JSON.parse(fs.readFileSync(0, 'utf8'));
const g = await import(pathToFileURL(mod).href);
const out = cases.map(([pred, receipts]) => {
  try { return g.claimStatus(pred, tables, receipts).status; }
  catch (e) { if (e instanceof g.GPError) return 'error:' + e.code; throw e; }
});
process.stdout.write(JSON.stringify(out) + '\n');
"""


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


def judge(kind, want, got):
    if kind == "bug":
        return got != "holding"
    return got == want


def main(argv):
    forest, node, use_node = None, None, True
    for a in argv:
        if a.startswith("--forest="):
            forest = a.split("=", 1)[1]
        elif a.startswith("--node="):
            node = a.split("=", 1)[1]
        elif a == "--no-node":
            use_node = False
        else:
            sys.stderr.write(__doc__)
            return 2
    root = find_forest(forest)
    if root is None:
        sys.stderr.write("cannot find %s; pass --forest=PATH\n" % MARKER)
        return 2
    sys.path.insert(0, os.path.join(root, "conformance", "v1.2", "python"))
    import gp_v12 as g  # noqa: E402

    results = {"python": []}
    for kind, name, mf, receipts, want in CASES:
        try:
            results["python"].append(g.claim_status(contract(mf), TABLES, receipts)["status"])
        except g.GPError as e:
            results["python"].append("error:" + e.code)

    node = (node or shutil.which("node")) if use_node else None
    if node:
        mod = os.path.join(root, "conformance", "v1.2", "js", "gp_v12.mjs")
        payload = json.dumps({"mod": mod, "tables": TABLES, "cases": [[contract(c[2]), c[3]] for c in CASES]})
        pr = subprocess.run([node, "--input-type=module", "-e", NODE_SNIPPET], input=payload.encode("utf-8"),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if pr.returncode != 0:
            sys.stderr.write("node run failed: %s\n" % pr.stderr.decode("utf-8", "replace")[-400:])
            return 2
        results["node"] = json.loads(pr.stdout.decode("utf-8"))
    elif use_node:
        sys.stdout.write("note: node not found; checked the Python engine only (pass --node=PATH)\n")

    failed = total = 0
    for impl in sorted(results):
        for (kind, name, mf, receipts, want), got in zip(CASES, results[impl]):
            total += 1
            ok = judge(kind, want, got)
            failed += 0 if ok else 1
            expect = 'not "holding"' if kind == "bug" else '"%s"' % want
            sys.stdout.write("%s %-6s %-7s %s :: status %s, expected %s\n"
                             % ("ok  " if ok else "FAIL", impl, kind, name, json.dumps(got), expect))
    sys.stdout.write("python %s: %s %d/%d cases hold\n"
                     % (sys.version.split()[0], "PASS" if not failed else "FAIL", total - failed, total))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
