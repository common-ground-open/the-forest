# SPDX-License-Identifier: Apache-2.0
"""Mutation test: plant deliberate bugs and prove the v1.2 suite catches each one.

usage: python tools/mutate_v12.py [--node=PATH_TO_NODE] [--only=SUBSTRING]

For every mutant, the pack is copied to a temporary folder, exactly one source
line is changed, and the matching runner (Python or Node) must FAIL. A control
run with no mutation must PASS. Exit 0 only when every mutant is killed.
Standard library only.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
PY, JS = "python/gp_v12.py", "js/gp_v12.mjs"

MUTANTS = [
    # fork quarantine and resend acks
    (PY, "fork detection disabled", "if last is not None and seq <= last[0] and seq in seen:", "if False:"),
    (JS, "fork detection disabled", "if (last !== null && seq <= last[0] && has(seen, String(seq)))", "if (false)"),
    (PY, "quarantine does not follow a pending rotation", "while k in self.successor:", "while False:"),
    (JS, "quarantine does not follow a pending rotation", "while (has(this.successor, k))", "while (false)"),
    (PY, "self-rotation not singled out under quarantine",
     'if p["kind"] == "key" and b.get("op") == "rotate" and b.get("key") == key:', "if False:"),
    (JS, "self-rotation not singled out under quarantine",
     "if (p.kind === 'key' && b.op === 'rotate' && b.key === key)", "if (false)"),
    (PY, "single keeper may clear by retire",
     'raise GPError("E_SOD_KEEPER_QUORUM", "quarantine clears only by keeper_quorum approval")', "pass"),
    (JS, "single keeper may clear by retire",
     "if (this.quarantined(b.key) !== null) fail('E_SOD_KEEPER_QUORUM'", "if (false) fail('E_SOD_KEEPER_QUORUM'"),
    (PY, "clearance does not retire the forked key", 't["until"] = max(idx + 1, t["from"])', "pass"),
    (JS, "clearance does not retire the forked key",
     "if (t.until === null || t.until > idx + 1) t.until = Math.max(idx + 1, t.from);", ""),
    (PY, "identical resend treated as duplicate", "if jcs(p) == self.packet_bytes[pid]:", "if False:"),
    (JS, "identical resend treated as duplicate", "if (jcs(p).toString('hex') === this.packet_bytes[pid])", "if (false)"),
    # AES-256-GCM and the Vault
    (PY, "GCM tag not checked on decrypt", "if not hmac.compare_digest(_gctr(rk, j0, s.to_bytes(16, \"big\")), tag):",
     "if False:"),
    (PY, "GHASH length block swapped",
     "s = _ghash(h, _pad16(aad) + _pad16(ct) + (8 * len(aad)).to_bytes(8, \"big\") + (8 * len(ct)).to_bytes(8, \"big\"))\n    tag",
     "s = _ghash(h, _pad16(aad) + _pad16(ct) + (8 * len(ct)).to_bytes(8, \"big\") + (8 * len(aad)).to_bytes(8, \"big\"))\n    tag"),
    (PY, "AES MixColumns xtime dropped", "m += [a[r] ^ t ^ _xtime(a[r] ^ a[(r + 1) % 4]) for r in range(4)]",
     "m += [a[r] ^ t ^ (a[r] ^ a[(r + 1) % 4]) for r in range(4)]"),
    (PY, "AEAD accepts non-96-bit nonces on seal",
     "        raise GPError(\"E_VAULT_NONCE\")\n    ct, tag = gcm_encrypt", "        pass\n    ct, tag = gcm_encrypt"),
    (JS, "AEAD accepts non-96-bit nonces on seal",
     "if (nonce.length !== 12) fail('E_VAULT_NONCE');\n  const [ct, tag]", "const [ct, tag]"),
    (PY, "vault AAD does not bind the pointer", '"packet": packet, "pointer": pointer})', '"packet": packet, "pointer": ""})'),
    (JS, "vault AAD does not bind the epoch", "jcs({ digest, epoch, grove, packet, pointer })",
     "jcs({ digest, epoch: '', grove, packet, pointer })"),
    (PY, "crypto-shred keeps the data key", 'self.vault["data_keys"].pop(dg, None)', "pass"),
    (JS, "crypto-shred keeps the data key", "if (this.aead()) delete this.vault.data_keys[dg];", "if (this.aead()) {}"),
    (PY, "plaintext not checked against the committed digest",
     '    if disclosure_digest(disc) != rec["digest"]:\n        raise GPError("E_VAULT_DIGEST")\n    return disc',
     "    return disc"),
    # gp-pred-v1
    (PY, "decimals through floating point", 'n = int(ip) * DEC_SCALE + int((fp + "0" * 18)[:18])',
     "n = int(float(body) * DEC_SCALE)"),
    (JS, "decimals through floating point", "const n = BigInt(ip) * DEC_SCALE + BigInt((fp + '0'.repeat(18)).slice(0, 18));",
     "const n = BigInt(Math.round(Number(body) * 1e18));"),
    (PY, "undeclared parameters accepted", "if k not in req and k not in opt:", "if False:"),
    (JS, "undeclared parameters accepted", "if (!req.includes(k) && !opt.includes(k)) PE(", "if (false) PE("),
    (PY, "missing_record allowed on an open world", 'if world != "closed":', "if False:"),
    (PY, "erasable-field restriction dropped",
     'if ent + "." + f in erasable and (det not in ERASABLE_OK or f != pa.get("field")):', "if False:"),
    (JS, "erasable-field restriction dropped",
     "if (erasable.has(ent + '.' + f) && (!ERASABLE_OK.includes(det) || f !== pa.field))", "if (false)"),
    (PY, "T1: open-world not_detected restores a claim", 'elif pr["world"] == "open" and pr["findings"] == 0:',
     "elif False:"),
    (JS, "T1: open-world not_detected restores a claim", "} else if (pr.world === 'open' && pr.findings === 0) flagged = true;",
     "}"),
    (PY, "T2: field contradiction suppressible", '    if contradiction:\n        status = "falsified"',
     '    if contradiction and status != "holding":\n        status = "falsified"'),
    (JS, "findings sorted by UTF-16 instead of JCS bytes", "findings = findings.sort(jkeyCmp);",
     "findings = findings.sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));"),
    # Merkle and checkpoints
    (PY, "no leaf/node domain separation", 'return sha256(b"\\x00" + data)', "return sha256(data)"),
    (JS, "no leaf/node domain separation", "export const leafHash = (d) => sha256(Buffer.concat([Buffer.from([0]), d]));",
     "export const leafHash = (d) => sha256(d);"),
    (PY, "consistency ignores the first root", "if sn != 0 or fr != rm or sr != rn:", "if sn != 0 or sr != rn:"),
    (JS, "consistency ignores the first root", "if (sn !== 0 || !fr.equals(rm) || !sr.equals(rn))", "if (sn !== 0 || !sr.equals(rn))"),
    (PY, "inclusion proof length not bounded", 'raise GPError("E_MERKLE_PROOF", "proof too long")\n        if fn & 1 or fn == sn:\n            r =',
     'pass\n        if fn & 1 or fn == sn:\n            r ='),
    (JS, "inclusion proof length not bounded", "if (sn === 0) fail('E_MERKLE_PROOF', 'proof too long');\n    if (odd(fn) || fn === sn) {\n      r =",
     "if (odd(fn) || fn === sn) {\n      r ="),
    (PY, "checkpoint counts devices, not members", 'members.add(r["member_id"])', 'members.add(s["key"])'),
    (JS, "checkpoint counts devices, not members", "members.add(r.member_id);", "members.add(s.key);"),
    (PY, "checkpoint accepts non-keeper signers", 'or "keeper" not in r["roles"]', "or False"),
    (PY, "checkpoint root not compared", 'or cp["root"] != grove.merkle_root().hex()', ""),
    (JS, "checkpoint root not compared", " || cp.root !== grove.merkleRoot().toString('hex')", ""),
]


def main(argv):
    import shutil as sh
    node = os.environ.get("NODE") or sh.which("node")
    only = None
    for a in argv:
        if a.startswith("--node="):
            node = a.split("=", 1)[1]
        elif a.startswith("--only="):
            only = a.split("=", 1)[1]
        else:
            sys.stdout.write("unknown argument: %s\n" % a)
            return 2
    if not node:
        sys.stdout.write("node not found; pass --node=PATH\n")
        return 2
    runners = {PY: [sys.executable, "python/run_v12.py", "--quiet", "--no-cli"],
               JS: [node, "js/run_v12.mjs", "--quiet", "--no-cli"]}
    tmp = tempfile.mkdtemp(prefix="gp-v12-mut-")
    killed, survived, broken = 0, [], []
    try:
        work = os.path.join(tmp, "pack")
        for d in ("python", "js", "vectors"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(work, d),
                            ignore=shutil.ignore_patterns("__pycache__"))
        for lang in (PY, JS):
            p = subprocess.run(runners[lang], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if p.returncode != 0:
                sys.stdout.write("CONTROL FAILED for %s: %s\n" % (lang, p.stdout.decode()[-300:]))
                return 1
        sys.stdout.write("control: python and node runners pass unmutated\n")
        for lang, label, old, new in MUTANTS:
            if only and only not in label:
                continue
            path = os.path.join(work, lang)
            with open(path, "rb") as f:
                src = f.read().decode("ascii")
            if src.count(old) != 1:
                broken.append("%s [%s]: pattern found %d times" % (label, lang, src.count(old)))
                continue
            with open(path, "wb") as f:
                f.write(src.replace(old, new).encode("ascii"))
            try:
                p = subprocess.run(runners[lang], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            finally:
                with open(path, "wb") as f:
                    f.write(src.encode("ascii"))
            tag = "node  " if lang == JS else "python"
            if p.returncode != 0:
                killed += 1
                last = (p.stdout.decode("utf-8", "replace").strip().splitlines() or ["crash"])[-1]
                sys.stdout.write("killed   %s %s  (%s)\n" % (tag, label, last))
            else:
                survived.append("%s %s" % (tag, label))
                sys.stdout.write("SURVIVED %s %s\n" % (tag, label))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for b in broken:
        sys.stdout.write("BROKEN   %s\n" % b)
    total = killed + len(survived) + len(broken)
    sys.stdout.write("mutation: %s %d/%d killed\n" % ("PASS" if not survived and not broken else "FAIL", killed, total))
    return 0 if not survived and not broken else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
