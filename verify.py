#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-platform, zero-dependency verification runner for The Forest.

Verifies vector-set SHA-256 hashes against CONFORMANCE-HASHES.md and runs
every shipped conformance suite using only Python 3.9+ stdlib and Node 18+.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def run_step(label: str, cmd: list[str], cwd: Path) -> None:
    print(f"\n=== {label} ===")
    print(f"cwd: {cwd.relative_to(ROOT) if cwd != ROOT else '.'}")
    print(f"cmd: {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=str(cwd))
    if proc.returncode != 0:
        raise SystemExit(f"FAILED ({proc.returncode}): {label}")


def verify_conformance_hashes() -> None:
    print("\n=== Verify CONFORMANCE-HASHES.md ===")
    hashes_doc = (ROOT / "CONFORMANCE-HASHES.md").read_text(encoding="utf-8")
    expected_sets = dict(
        re.findall(r"\|\s*`(v[0-9a-zA-Z._-]+)`\s*\|[^|]+\|\s*\d+\s*\|\s*`sha256:([0-9a-f]{64})`\s*\|", hashes_doc)
    )
    if not expected_sets:
        raise SystemExit("FAILED: no vector-set hashes parsed from CONFORMANCE-HASHES.md")

    for ver, expected_set_digest in sorted(expected_sets.items()):
        vec_dir = ROOT / "conformance" / ver / "vectors"
        if not vec_dir.is_dir():
            raise SystemExit(f"FAILED: missing vector directory for {ver}: {vec_dir}")
        entries = []
        for p in sorted(vec_dir.glob("*.json")):
            entries.append((p.name, hashlib.sha256(p.read_bytes()).hexdigest()))
        manifest = "".join(f"{d}  {n}\n" for n, d in entries).encode("utf-8")
        actual_set_digest = hashlib.sha256(manifest).hexdigest()
        if actual_set_digest != expected_set_digest:
            raise SystemExit(
                f"FAILED: {ver} vector-set hash mismatch!\n"
                f"  expected: sha256:{expected_set_digest}\n"
                f"  actual:   sha256:{actual_set_digest}"
            )
        print(f"OK: {ver} ({len(entries)} files) sha256:{actual_set_digest}")


def verify_examples(py: str, node: str) -> None:
    print("\n=== Verify examples/garden-to-forest ===")
    ex_dir = ROOT / "examples" / "garden-to-forest"
    good = (ex_dir / "sample-decision-packet.json").read_bytes()
    bad = (ex_dir / "tampered-decision-packet.json").read_bytes()
    pub = "I6wHcKEGAkFgSo5gpHFm4-W0A01O4yHb4Zs0LoWyFUQ"
    v11 = ROOT / "conformance" / "v1.1"
    for label, cmd in (
        ("Python gp_cli.py", [py, str(v11 / "python" / "gp_cli.py"), "verify", f"--pub={pub}"]),
        ("Node gp_cli.mjs", [node, str(v11 / "js" / "gp_cli.mjs"), "verify", f"--pub={pub}"]),
    ):
        p_ok = subprocess.run(cmd, input=good, capture_output=True)
        if p_ok.returncode != 0:
            raise SystemExit(f"FAILED: {label} rejected sample-decision-packet.json: {p_ok.stdout!r} {p_ok.stderr!r}")
        p_bad = subprocess.run(cmd, input=bad, capture_output=True)
        if p_bad.returncode == 0:
            raise SystemExit(f"FAILED: {label} accepted tampered-decision-packet.json!")
        print(f"OK: {label} -> valid={p_ok.stdout.decode('utf-8').strip()} | tampered={p_bad.stdout.decode('utf-8').strip()}")


def verify_mini_grove(py: str, node: str) -> None:
    print("\n=== Verify examples/mini-grove (RFC-0002 intake, reconciliation & HTML CSP) ===")
    mg = ROOT / "examples" / "mini-grove" / "mini_grove.py"
    p = subprocess.run([py, str(mg), "reconcile"], capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit(f"FAILED: mini_grove.py reconcile failed: {p.stdout} {p.stderr}")
    report = json.loads(p.stdout)
    slots = sorted(item["slot"] for item in report["intake"])
    if slots != ["org.inventory", "org.procurement", "org.ticketing"]:
        raise SystemExit(f"FAILED: unexpected mini_grove intake slots: {slots}")
    if len(report["findings"]) != 1 or report["findings"][0]["billing_variance_seats"] != 5 or len(report["findings"][0]["open_offboarding_tickets"]) != 4:
        raise SystemExit(f"FAILED: unexpected mini_grove findings: {report['findings']}")

    # Verify schema-drift protection rejects an unconfirmed renamed CSV header
    with tempfile.TemporaryDirectory() as tmp:
        tmp_in = Path(tmp) / "inputs"
        shutil.copytree(ROOT / "examples" / "mini-grove" / "inputs", tmp_in)
        assets = tmp_in / "assets.csv"
        assets.write_text(assets.read_text(encoding="utf-8").replace("Active Seats", "Seat Count"), encoding="utf-8")
        p_drift = subprocess.run([py, str(mg), "reconcile", "--inputs", str(tmp_in)], capture_output=True, text=True)
        if p_drift.returncode == 0 or "UNCONFIRMED_SCHEMA_DRIFT" not in (p_drift.stdout + p_drift.stderr):
            raise SystemExit(f"FAILED: mini_grove did not reject renamed CSV header: {p_drift.stdout} {p_drift.stderr}")

        # Verify mini-grove.html strict CSP + sha256 script lock + node --check + 0 external URLs
        html_path = ROOT / "examples" / "mini-grove" / "mini-grove.html"
        text = html_path.read_text(encoding="utf-8")
        csp_m = re.search(r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"', text, flags=re.I)
        if not csp_m:
            raise SystemExit("FAILED: mini-grove.html missing Content-Security-Policy meta tag")
        csp = csp_m.group(1)
        for req in ("default-src 'none'", "connect-src 'none'", "form-action 'none'", "base-uri 'none'"):
            if req not in csp:
                raise SystemExit(f"FAILED: mini-grove.html CSP missing {req}")
        sm = re.search(r"script-src\s+([^;]+)", csp)
        if not sm or "'unsafe-inline'" in sm.group(1) or "'unsafe-eval'" in sm.group(1):
            raise SystemExit("FAILED: mini-grove.html CSP script-src unsafe or missing")
        scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", text, flags=re.DOTALL | re.I)
        expected_hashes = []
        for idx, body in enumerate(scripts, start=1):
            tok = "'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii") + "'"
            expected_hashes.append(tok)
            js_f = Path(tmp) / f"mg_{idx}.js"
            js_f.write_text(body, encoding="utf-8")
            chk = subprocess.run([node, "--check", str(js_f)])
            if chk.returncode != 0:
                raise SystemExit(f"FAILED: mini-grove.html inline script #{idx} failed node --check")
        if sorted(re.findall(r"'sha256-[A-Za-z0-9+/=]+'", sm.group(1))) != sorted(expected_hashes):
            raise SystemExit("FAILED: mini-grove.html CSP script-src hashes do not match inline scripts")
        urls = re.findall(r"https?://[^\s\"'<>`)]+", text, flags=re.I)
        if urls:
            raise SystemExit(f"FAILED: mini-grove.html contains external URLs: {urls[:5]}")

        # Runtime fail-closed security regression test for mini-grove.html verifyPacket()
        sec_js = Path(tmp) / "sec_minigrove.cjs"
        sec_js.write_text(
            r"""
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');

const html = fs.readFileSync(process.argv[2], 'utf8');
const scripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)].map(m => m[1]);
const mainSrc = scripts[1];
const cut = mainSrc.indexOf('/* ===================== state ===================== */');
if (cut < 0) throw new Error('state marker not found');
const coreSrc = mainSrc.slice(0, cut) + '\n;globalThis.__M__ = { SAMPLE_PACKET, verifyPacket, canon, sha256Hex };\n})();';

const sandbox = {
  console, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView, BigInt,
  Math, Date, JSON, Map, Set, Object, Array, Number, String, Boolean, RegExp, Error, Promise,
  crypto: crypto.webcrypto,
  btoa: s => Buffer.from(s, 'binary').toString('base64'),
  atob: s => Buffer.from(s, 'base64').toString('binary'),
};
sandbox.globalThis = sandbox;
vm.runInNewContext(coreSrc, sandbox);

(async () => {
  const { SAMPLE_PACKET, verifyPacket, canon } = sandbox.__M__;

  // 1. Valid enrolled packet MUST pass
  const rOk = await verifyPacket(SAMPLE_PACKET);
  if (!rOk.ok) throw new Error('Expected valid sample packet to pass, got: ' + JSON.stringify(rOk));

  // 2. Junk short signature ("AAAA") with recomputed valid ID MUST fail closed
  const junk = JSON.parse(JSON.stringify(SAMPLE_PACKET));
  junk.sig.value = 'AAAA';
  const rJunk = await verifyPacket(junk);
  if (rJunk.ok || rJunk.code !== 'E_SIG_ENCODING') throw new Error('Junk sig MUST fail with E_SIG_ENCODING: ' + JSON.stringify(rJunk));

  // 3. 64-byte invalid signature with recomputed valid ID MUST fail closed
  const badSig = JSON.parse(JSON.stringify(SAMPLE_PACKET));
  badSig.sig.value = Buffer.alloc(64, 0x11).toString('base64url');
  const rBadSig = await verifyPacket(badSig);
  if (rBadSig.ok) throw new Error('Invalid 64-byte sig MUST fail: ' + JSON.stringify(rBadSig));

  // 4. Tampered choice MUST fail with E_ID
  const tamp = JSON.parse(JSON.stringify(SAMPLE_PACKET));
  tamp.body.choice = 'a';
  const rTamp = await verifyPacket(tamp);
  if (rTamp.ok || rTamp.code !== 'E_ID') throw new Error('Tampered packet MUST fail with E_ID: ' + JSON.stringify(rTamp));

  // 5. Cryptographically valid signature from an UNENROLLED key MUST fail with E_KEY_UNENROLLED
  const kp = crypto.generateKeyPairSync('ed25519');
  const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  const unenrolled = JSON.parse(JSON.stringify(SAMPLE_PACKET));
  delete unenrolled.id; delete unenrolled.sig;
  unenrolled.issuer.key = 'ed25519:' + rawPub.toString('base64url');
  const digest = crypto.createHash('sha256').update(Buffer.from(canon(unenrolled), 'utf8')).digest();
  const msg = Buffer.concat([Buffer.from('grove-packet.v1/sig\n', 'utf8'), digest]);
  unenrolled.id = 'gp1:sha256:' + digest.toString('hex');
  unenrolled.sig = { alg: 'Ed25519', value: crypto.sign(null, msg, kp.privateKey).toString('base64url') };
  const rUnen = await verifyPacket(unenrolled);
  if (rUnen.ok || rUnen.code !== 'E_KEY_UNENROLLED') throw new Error('Unenrolled key MUST fail with E_KEY_UNENROLLED: ' + JSON.stringify(rUnen));

  // 6. issuer.role MUST fail with E_ROLE_UNENROLLED
  const rolePkt = JSON.parse(JSON.stringify(SAMPLE_PACKET));
  rolePkt.issuer.role = 'approver';
  const rRole = await verifyPacket(rolePkt);
  if (rRole.ok || rRole.code !== 'E_ROLE_UNENROLLED') throw new Error('issuer.role MUST fail with E_ROLE_UNENROLLED: ' + JSON.stringify(rRole));

  console.log('OK: mini-grove.html fail-closed security suite passed (6/6: valid OK, junk AAAA rejected, bad 64B sig rejected, E_ID tamper rejected, E_KEY_UNENROLLED rejected, E_ROLE_UNENROLLED rejected)');
})().catch(e => { console.error(e); process.exit(1); });
""",
            encoding="utf-8",
        )
        sec_run = subprocess.run([node, str(sec_js), str(html_path)])
        if sec_run.returncode != 0:
            raise SystemExit("FAILED: mini-grove.html fail-closed security regression suite failed")
    print("OK: mini_grove CLI + mini-grove.html (CSP sha256-locked, node --check, 0 external URLs, schema drift blocked, fail-closed Ed25519 verified)")


def verify_forest_seed(node: str) -> None:
    print("\n=== Verify examples/forest-seed (double-click starter, SQLite, Ed25519, read-only LLM) ===")
    seed_dir = ROOT / "examples" / "forest-seed"
    ui_path = seed_dir / "ui.html"
    text = ui_path.read_text(encoding="utf-8")
    csp_m = re.search(r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"', text, flags=re.I)
    if not csp_m:
        raise SystemExit("FAILED: forest-seed/ui.html missing CSP")
    csp = csp_m.group(1)
    for req in ("default-src 'none'", "connect-src 'self'", "form-action 'none'", "base-uri 'none'"):
        if req not in csp:
            raise SystemExit(f"FAILED: forest-seed/ui.html CSP missing {req}")
    sm = re.search(r"script-src\s+([^;]+)", csp)
    if not sm or "'unsafe-inline'" in sm.group(1) or "'unsafe-eval'" in sm.group(1):
        raise SystemExit("FAILED: forest-seed/ui.html CSP script-src unsafe")
    scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", text, flags=re.DOTALL | re.I)
    expected_hashes = []
    with tempfile.TemporaryDirectory() as tmp:
        for idx, body in enumerate(scripts, start=1):
            tok = "'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii") + "'"
            expected_hashes.append(tok)
            js_f = Path(tmp) / f"fs_{idx}.js"
            js_f.write_text(body, encoding="utf-8")
            chk = subprocess.run([node, "--check", str(js_f)])
            if chk.returncode != 0:
                raise SystemExit(f"FAILED: forest-seed/ui.html script #{idx} failed node --check")
    if sorted(re.findall(r"'sha256-[A-Za-z0-9+/=]+'", sm.group(1))) != sorted(expected_hashes):
        raise SystemExit("FAILED: forest-seed/ui.html CSP script-src hashes mismatch")
    bad_urls = [u for u in re.findall(r"https?://[^\s\"'<>`)]+", text, flags=re.I) if not u.startswith("http://127.0.0.1")]
    if bad_urls:
        raise SystemExit(f"FAILED: forest-seed/ui.html contains external URLs: {bad_urls[:5]}")

    sys.path.insert(0, str(seed_dir))
    import seed_core  # type: ignore

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def hjson(url: str, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    real_id = seed_core.SAMPLE_PACKET["id"]
    fake_id = "gp1:sha256:" + ("deadbeef" * 8)

    class MockLLM(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0") or 0)
            req_body = json.loads(self.rfile.read(ln).decode("utf-8"))
            assert self.headers.get("Authorization") == "Bearer test-ram-key"
            assert "gp-seed-context-v1" in req_body["messages"][1]["content"]
            out = json.dumps({"choices": [{"message": {"content": f"Cited {real_id} and fake {fake_id}"}}]}).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    mock_llm = HTTPServer(("127.0.0.1", 0), MockLLM)
    llm_port = mock_llm.server_address[1]
    threading.Thread(target=mock_llm.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "seed.db"
            s1 = seed_core.create_server(seed_dir, db, host="127.0.0.1", port=0)
            b1 = f"http://127.0.0.1:{s1.server_address[1]}"
            threading.Thread(target=s1.serve_forever, daemon=True).start()
            try:
                st, r = hjson(b1 + "/api/note", {"text": "First seed note"})
                assert st == 200 and len(r["state"]["notes"]) == 1
                st, r = hjson(b1 + "/api/sample", {"key": "budget_csv"})
                assert st == 200 and not r["is_drift"]
                st, r = hjson(b1 + "/api/confirm_csv", {"info": r["info"]})
                assert st == 200 and len(r["state"]["tables"]) == 1
                st, r = hjson(b1 + "/api/sample", {"key": "drift_csv"})
                assert st == 200 and r["is_drift"] is True
                st, r = hjson(b1 + "/api/sample", {"key": "packet"})
                assert st == 200 and r["verified"]["id"] == real_id
                st, r = hjson(b1 + "/api/sample", {"key": "tampered_packet"})
                assert st == 400 and r["code"] == "E_ID"
                st, r = hjson(b1 + "/api/llm/config", {"provider": "openai_compat", "endpoint": f"http://127.0.0.1:{llm_port}/v1/chat/completions", "model": "mock", "api_key": "test-ram-key"})
                assert st == 200
                st, r = hjson(b1 + "/api/llm/ask", {"question": "Summarize"})
                assert st == 200 and r["citations"]["ok"] == 1 and r["citations"]["fabricated"] == 1
            finally:
                s1.shutdown()
                s1.server_close()

            s2 = seed_core.create_server(seed_dir, db, host="127.0.0.1", port=0)
            threading.Thread(target=s2.serve_forever, daemon=True).start()
            try:
                st, snap = hjson(f"http://127.0.0.1:{s2.server_address[1]}/api/state")
                assert st == 200 and len(snap["notes"]) == 1 and len(snap["tables"]) == 1 and len(snap["packets"]) == 1
            finally:
                s2.shutdown()
                s2.server_close()
    finally:
        mock_llm.shutdown()
        mock_llm.server_close()
    print("OK: forest-seed starter (ui.html CSP sha256-locked, SQLite restart persistence, Ed25519 + E_ID, drift guard, read-only LLM + citation checker)")


def main() -> int:
    py = sys.executable
    node = shutil.which("node")
    if not node:
        raise SystemExit("ERROR: `node` (18+) not found on PATH. Required for JS conformance checks.")

    print(f"Python: {sys.version.split()[0]} ({py})")
    node_ver = subprocess.check_output([node, "--version"], text=True).strip()
    print(f"Node:   {node_ver} ({node})")

    # 0. Verify canonical vector-set SHA-256 hashes + Garden->Forest & Mini-Grove examples
    verify_conformance_hashes()
    verify_examples(py, node)
    verify_mini_grove(py, node)
    verify_forest_seed(node)

    # 1. Conformance v1.0 (Python + Node + cross-check)
    v10_dir = ROOT / "conformance" / "v1.0"
    run_step("conformance v1.0 (Python)", [py, "python/run_vectors.py"], v10_dir)
    run_step("conformance v1.0 (Node)", [node, "js/run_vectors.mjs"], v10_dir)
    run_step("conformance v1.0 (cross-check)", [py, "cross_check.py"], v10_dir)

    # 2. Conformance v1.1 delta (Python + Node + cross-check)
    v11_dir = ROOT / "conformance" / "v1.1"
    run_step("conformance v1.1 delta (Python)", [py, "python/run_delta.py"], v11_dir)
    run_step("conformance v1.1 delta (Node)", [node, "js/run_delta.mjs"], v11_dir)
    run_step("conformance v1.1 delta (cross-check)", [py, "cross_check_delta.py"], v11_dir)

    # 3. Conformance v1.2 (fork quarantine, predicates, Vault AES-GCM, Merkle Ring 2)
    v12_dir = ROOT / "conformance" / "v1.2"
    if v12_dir.is_dir() and (v12_dir / "cross_check_v12.py").is_file():
        run_step("conformance v1.2 (Python)", [py, "python/run_v12.py"], v12_dir)
        run_step("conformance v1.2 (Node)", [node, "js/run_v12.mjs"], v12_dir)
        run_step("conformance v1.2 (cross-check)", [py, "cross_check_v12.py"], v12_dir)

    print("\n======================================")
    print("ALL THE FOREST CONFORMANCE CHECKS OK")
    print("======================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
