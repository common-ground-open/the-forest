#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run every grove-packet.v1 conformance vector against the Python implementation.

Usage: python3 run_vectors.py [VECTORS_DIR] [-v]
Exit status 0 only if 100% of cases pass.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from grove_packet.conformance import run_case, same  # noqa: E402
from grove_packet.codec import jcs  # noqa: E402


def main(argv):
    verbose = "-v" in argv
    args = [a for a in argv if a != "-v"]
    vdir = args[0] if args else os.path.join(HERE, "..", "vectors")
    files = sorted(f for f in os.listdir(vdir) if f.endswith(".json") and f != "manifest.json")
    total = passed = 0
    for f in files:
        with open(os.path.join(vdir, f), "rb") as fh:
            suite = json.loads(fh.read().decode("utf-8"))
        fp = 0
        for c in suite["cases"]:
            total += 1
            actual = run_case(c)
            if same(actual, c["expect"]):
                passed += 1
                fp += 1
                if verbose:
                    print("  ok   %s :: %s" % (f, c["name"]))
            else:
                print("  FAIL %s :: %s" % (f, c["name"]))
                print("       expected: %s" % jcs(c["expect"])[:400])
                print("       actual:   %s" % jcs(actual)[:400])
        print("%-28s %4d/%-4d" % (f, fp, len(suite["cases"])))
    print("python: %d/%d conformance cases passed" % (passed, total))
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
