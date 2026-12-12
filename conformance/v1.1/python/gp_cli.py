# SPDX-License-Identifier: Apache-2.0
"""gp CLI (Python). Portability rules (RFC-0001 Draft 0.2 section 9.3):
  * every option accepts --flag=value, so values starting with '-' parse;
  * stdin is read as raw bytes, stdout is written as raw UTF-8 with LF only;
  * exit 0 = ok, 1 = rejected (error code on stdout), 2 = usage error.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gp_core as g  # noqa: E402


def out(b):
    sys.stdout.buffer.write(b)
    sys.stdout.buffer.flush()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="gp", allow_abbrev=False)
    sub = ap.add_subparsers(dest="cmd")
    sub.required = True
    sub.add_parser("jcs")
    sub.add_parser("id")
    sub.add_parser("render")
    t = sub.add_parser("tag")
    t.add_argument("--key", required=True)
    t.add_argument("--path", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--seed", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--pub", required=True)
    a = ap.parse_args(argv)
    data = sys.stdin.buffer.read()
    try:
        val = g.parse_json(data)
        if a.cmd == "jcs":
            out(g.jcs(val) + b"\n")
        elif a.cmd == "id":
            out(g.packet_id(val).encode("ascii") + b"\n")
        elif a.cmd == "render":
            out(g.render(val))
        elif a.cmd == "tag":
            out(g.match_tag(g.b64d(a.key, "E_KEY_ENCODING"), a.path, val).encode("ascii") + b"\n")
        elif a.cmd == "sign":
            seed = g.b64d(a.seed, "E_KEY_ENCODING")
            if len(seed) != 32:
                raise g.GPError("E_KEY_ENCODING")
            out(g.jcs(g.sign_packet(val, seed)) + b"\n")
        elif a.cmd == "verify":
            pub = g.b64d(a.pub, "E_KEY_ENCODING")
            if len(pub) != 32:
                raise g.GPError("E_KEY_ENCODING")
            g.check_schema(val)
            if val["issuer"]["key"] != g.key_str(pub):
                raise g.GPError("E_KEY_MISMATCH")
            g.verify_packet_crypto(val)
            out(b"ok " + val["id"].encode("ascii") + b"\n")
    except g.GPError as e:
        out(e.code.encode("ascii") + b"\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
