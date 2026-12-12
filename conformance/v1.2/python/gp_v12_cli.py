# SPDX-License-Identifier: Apache-2.0
"""gp v1.2 CLI (Python 3.9+ stdlib). Portability rules (RFC-0001 section 9.3):
  * every option accepts --flag=value, so base64url values starting with '-' parse;
  * stdin is read as raw bytes, stdout is written as raw bytes with LF only;
  * exit 0 = ok, 1 = rejected (reason code alone on stdout), 2 = usage error.

Commands (v1.1 carried): jcs, id, render, tag, sign, verify
Commands (v1.2):
  aead-seal --key=K --nonce=N --aad=A   stdin raw plaintext -> b64url(C||T)
  aead-open --key=K --nonce=N --aad=A   stdin b64url(C||T)  -> raw plaintext
  vault-seal --key=K --nonce=N --grove=G --epoch=E --packet=P --pointer=PTR
                                        stdin disclosure    -> JCS(record)
  vault-open --key=K                    stdin JSON record   -> disclosure
  merkle-root                           stdin [leaf hex...] -> root hex
  merkle-prove --index=I                stdin [leaf hex...] -> JCS(proof)
  merkle-verify --index=I --size=N --root=R    stdin {"leaf":hex,"proof":[...]} -> ok
  merkle-consistency --first=M          stdin [leaf hex...] -> JCS(proof)
  merkle-verify-consistency --first=M --second=N --root1=R1 --root2=R2
                                        stdin [proof hex...] -> ok
  pred                                  stdin {"predicate":..,"tables":..} -> JCS(result)
K, N, A are base64url (A may be empty: --aad=).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gp_v12 as g  # noqa: E402

SPEC = {
    "jcs": [], "id": [], "render": [], "tag": ["key", "path"], "sign": ["seed"], "verify": ["pub"],
    "aead-seal": ["key", "nonce", "aad"], "aead-open": ["key", "nonce", "aad"],
    "vault-seal": ["key", "nonce", "grove", "epoch", "packet", "pointer"], "vault-open": ["key"],
    "merkle-root": [], "merkle-prove": ["index"], "merkle-verify": ["index", "size", "root"],
    "merkle-consistency": ["first"],
    "merkle-verify-consistency": ["first", "second", "root1", "root2"], "pred": [],
}
_OPT = re.compile(r"--([a-z0-9]+)(?:=([\s\S]*))?")


def out(b):
    sys.stdout.buffer.write(b)
    sys.stdout.buffer.flush()


def usage(msg):
    sys.stderr.buffer.write(("usage: gp_v12 COMMAND [--flag=value ...]\ngp: error: " + msg + "\n").encode("utf-8"))
    sys.stderr.buffer.flush()
    return 2


def _int(s):
    if not re.fullmatch(r"0|[1-9][0-9]{0,14}", s):
        raise g.GPError("E_SCHEMA", "integer option")
    return int(s)


def _leaves(val):
    if not isinstance(val, list):
        raise g.GPError("E_MERKLE_ENCODING")
    out_ = []
    for h in val:
        if not isinstance(h, str) or not re.fullmatch(r"(?:[0-9a-f]{2})*", h):
            raise g.GPError("E_MERKLE_ENCODING")
        out_.append(bytes.fromhex(h))
    return out_


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in SPEC:
        return usage("invalid command")
    cmd, rest = argv[0], argv[1:]
    opts = {}
    i = 0
    while i < len(rest):
        a = rest[i]
        m = _OPT.fullmatch(a)
        if not m or m.group(1) not in SPEC[cmd]:
            return usage("unrecognized argument " + a)
        if m.group(2) is not None:
            opts[m.group(1)] = m.group(2)
        elif i + 1 < len(rest) and not rest[i + 1].startswith("-"):
            i += 1
            opts[m.group(1)] = rest[i]
        else:
            return usage("argument --%s: expected one argument (use --%s=VALUE)" % (m.group(1), m.group(1)))
        i += 1
    for k in SPEC[cmd]:
        if k not in opts:
            return usage("the following arguments are required: --" + k)
    data = sys.stdin.buffer.read()
    try:
        if cmd == "aead-seal":
            out(g.b64e(g.aead_seal(g.b64d(opts["key"], "E_VAULT_KEY"), g.b64d(opts["nonce"], "E_VAULT_NONCE"),
                                   g.b64d(opts["aad"]), data)).encode("ascii") + b"\n")
            return 0
        if cmd == "aead-open":
            txt = data[:-1] if data.endswith(b"\n") else data
            try:
                s = txt.decode("ascii")
            except UnicodeDecodeError:
                raise g.GPError("E_B64")
            out(g.aead_open(g.b64d(opts["key"], "E_VAULT_KEY"), g.b64d(opts["nonce"], "E_VAULT_NONCE"),
                            g.b64d(opts["aad"]), g.b64d(s)))
            return 0
        if cmd == "vault-seal":
            txt = data[:-1] if data.endswith(b"\n") else data
            try:
                disc = txt.decode("ascii")
            except UnicodeDecodeError:
                raise g.GPError("E_DISCLOSURE")
            g.open_disclosure(disc)
            for k in ("grove", "epoch", "packet", "pointer"):
                g.validate_value(opts[k])
            rec = g.vault_seal_record(g.b64d(opts["key"], "E_VAULT_KEY"), g.b64d(opts["nonce"], "E_VAULT_NONCE"),
                                      opts["grove"], opts["epoch"], opts["packet"], opts["pointer"], disc)
            out(g.jcs(rec) + b"\n")
            return 0
        val = g.parse_json(data)
        if cmd == "jcs":
            out(g.jcs(val) + b"\n")
        elif cmd == "id":
            out(g.packet_id(val).encode("ascii") + b"\n")
        elif cmd == "render":
            out(g.render(val))
        elif cmd == "tag":
            out(g.match_tag(g.b64d(opts["key"], "E_KEY_ENCODING"), opts["path"], val).encode("ascii") + b"\n")
        elif cmd == "sign":
            seed = g.b64d(opts["seed"], "E_KEY_ENCODING")
            if len(seed) != 32:
                raise g.GPError("E_KEY_ENCODING")
            out(g.jcs(g.sign_packet(val, seed)) + b"\n")
        elif cmd == "verify":
            pub = g.b64d(opts["pub"], "E_KEY_ENCODING")
            if len(pub) != 32:
                raise g.GPError("E_KEY_ENCODING")
            g.check_schema(val)
            if val["issuer"]["key"] != g.key_str(pub):
                raise g.GPError("E_KEY_MISMATCH")
            g.verify_packet_crypto(val)
            out(b"ok " + val["id"].encode("ascii") + b"\n")
        elif cmd == "vault-open":
            out(g.vault_open_record(val, opts["key"]).encode("ascii") + b"\n")
        elif cmd == "merkle-root":
            out(g.mth(_leaves(val)).hex().encode("ascii") + b"\n")
        elif cmd == "merkle-prove":
            out(g.jcs([h.hex() for h in g.inclusion_path(_int(opts["index"]), _leaves(val))]) + b"\n")
        elif cmd == "merkle-verify":
            if not isinstance(val, dict) or sorted(val) != ["leaf", "proof"]:
                raise g.GPError("E_SCHEMA")
            g.verify_inclusion(val["leaf"], _int(opts["index"]), _int(opts["size"]), val["proof"], opts["root"])
            out(b"ok\n")
        elif cmd == "merkle-consistency":
            out(g.jcs([h.hex() for h in g.consistency_path(_int(opts["first"]), _leaves(val))]) + b"\n")
        elif cmd == "merkle-verify-consistency":
            g.verify_consistency(_int(opts["first"]), _int(opts["second"]), opts["root1"], opts["root2"], val)
            out(b"ok\n")
        elif cmd == "pred":
            if not isinstance(val, dict) or sorted(val) != ["predicate", "tables"]:
                raise g.GPError("E_SCHEMA")
            out(g.jcs(g.eval_predicate(val["predicate"], val["tables"])) + b"\n")
    except g.GPError as e:
        out(e.code.encode("ascii") + b"\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
