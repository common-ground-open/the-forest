#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""grove-packet.v1 command line (Python reference). JSON in on stdin, JSON out on stdout.

  gp.py keygen                                  -> {"seed","key"}
  gp.py sign     --seed HEX        < unsigned   -> signed packet (JCS)
  gp.py redact   --seed HEX --ptr P [--ptr P]  < unsigned -> {"packet","disclosures"}
  gp.py verify   [--disclosures FILE]  < packet -> {"ok",...}   (exit 1 if invalid)
  gp.py guards   --grove G --ring N [--disclosures FILE] < packet -> {"failed":[...]}
  gp.py reconcile --config FILE [--store FILE] < log(JSON array of packet texts)
  gp.py render   [--reveal] [--disclosures FILE] < JSON array of packet texts
  gp.py cite     --ids FILE < text
  gp.py matchtag --key B64URL --path PTR < JSON value
  gp.py jcs      < any JSON
  gp.py numbers  < JSON array of 16-hex-digit IEEE-754 bit patterns -> array of strings
"""
import argparse
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from grove_packet import ed25519  # noqa: E402
from grove_packet.codec import b64u_decode, es6_number, jcs, parse_json, parse_json_bytes  # noqa: E402
from grove_packet.errors import GPError  # noqa: E402
from grove_packet.guards import run_guards  # noqa: E402
from grove_packet.ledger import match_tag, reconcile  # noqa: E402
from grove_packet.packet import key_string, redact, sign_packet, try_verify, verify  # noqa: E402
from grove_packet.render import check_citations, render  # noqa: E402


def stdin_bytes():
    return sys.stdin.buffer.read()


def load(path):
    with open(path, "rb") as fh:
        return parse_json_bytes(fh.read())


def write_utf8(s):
    sys.stdout.buffer.write(s.encode("utf-8"))


def out(v):
    write_utf8(jcs(v) + "\n")


def main(argv):
    ap = argparse.ArgumentParser(prog="gp.py")
    ap.add_argument("cmd")
    ap.add_argument("--seed")
    ap.add_argument("--ptr", action="append", default=[])
    ap.add_argument("--disclosures")
    ap.add_argument("--grove")
    ap.add_argument("--ring", type=int)
    ap.add_argument("--config")
    ap.add_argument("--store")
    ap.add_argument("--reveal", action="store_true")
    ap.add_argument("--ids")
    ap.add_argument("--key")
    ap.add_argument("--path")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            seed = os.urandom(32)
            out({"seed": seed.hex(), "key": key_string(ed25519.public_key(seed))})
        elif a.cmd == "sign":
            out(sign_packet(parse_json_bytes(stdin_bytes()), bytes.fromhex(a.seed)))
        elif a.cmd == "redact":
            u = parse_json_bytes(stdin_bytes())
            body, ds = redact(u["body"], a.ptr)
            u["body"], u["sd"] = body, {"alg": "sha-256"}
            out({"packet": sign_packet(u, bytes.fromhex(a.seed)), "disclosures": ds})
        elif a.cmd == "verify":
            r = try_verify(stdin_bytes(), load(a.disclosures) if a.disclosures else None)
            out(r)
            return 0 if r["ok"] else 1
        elif a.cmd == "guards":
            r = run_guards(stdin_bytes(), {"audience": {"grove": a.grove, "ring": a.ring}},
                           load(a.disclosures) if a.disclosures else None)
            out({"failed": r["failed"], "detail": r["detail"]})
            return 0 if not r["failed"] else 1
        elif a.cmd == "reconcile":
            out(reconcile(parse_json_bytes(stdin_bytes()), load(a.config), load(a.store) if a.store else None))
        elif a.cmd == "render":
            ps = [verify(t)["packet"] for t in parse_json_bytes(stdin_bytes())]
            write_utf8(render(ps, load(a.disclosures) if a.disclosures else {}, a.reveal))
        elif a.cmd == "cite":
            r = check_citations(stdin_bytes().decode("utf-8"), load(a.ids))
            out(r)
            return 0 if r["ok"] else 1
        elif a.cmd == "matchtag":
            out({"tag": match_tag(b64u_decode(a.key), a.path, parse_json_bytes(stdin_bytes()))})
        elif a.cmd == "jcs":
            write_utf8(jcs(parse_json_bytes(stdin_bytes())))
        elif a.cmd == "numbers":
            bits = json.loads(stdin_bytes().decode("ascii"))
            out([es6_number(struct.unpack(">d", bytes.fromhex(b))[0]) for b in bits])
        else:
            ap.error("unknown command " + a.cmd)
    except GPError as e:
        out({"ok": False, "error": e.code, "path": e.path})
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
