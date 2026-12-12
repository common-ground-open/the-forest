# grove-packet.v1 conformance kit

A clean-room, open-source conformance kit for the `grove-packet.v1` open protocol. It contains:

- `vectors/` — 406 JSON conformance cases, valid and hostile, each with an exact expected result or error code. CC0-1.0.
- `python/` — a reference implementation in pure Python 3.9+ standard library, including a pure-Python RFC 8032 Ed25519. No `pip install`. Apache-2.0.
- `js/` — an independent reference implementation for Node 18+, ESM, using only built-in `node:crypto`. No `npm install`. Apache-2.0.
- `cross_check.py` — a two-way interop proof with fresh random keys and salts on every run.
- `SPEC.md` — the normative protocol text, including the required check order and all error codes. CC0-1.0.
- `tools/gen_vectors.py` — a deterministic vector generator. Re-running it reproduces `vectors/` byte for byte.

All data is synthetic: `example.invalid`, fictional actors such as `steward-ash` and `keeper-cedar`, and
deterministic test seeds. There are no real organization, vendor or personal names.

## Quick start (from a clean unzip, nothing to install)

```sh
python3 python/run_vectors.py      # -> python: 406/406 conformance cases passed
node js/run_vectors.mjs            # -> node: 406/406 conformance cases passed
python3 cross_check.py             # -> cross-check: 165/165 interop checks passed (both directions)
./run_all.sh                       # all three, non-zero exit on any failure
```

`cross_check.py` accepts `--rounds N` and `--fuzz N`. Set `GP_NODE=/path/to/node` to test a specific Node binary.

## Verified environments

| Runtime | Vectors | Interop |
|---|---|---|
| Python 3.13.18 + Node 22.23.5 | 406/406 + 406/406 | 165/165, 2 rounds each way, 30k-double number fuzz |
| Python 3.9.25 + Node 18.20.8 (minimums) | 406/406 + 406/406 | 83/83 |

Python 3.9 also regenerates byte-identical vectors.

**Vector sensitivity.** To check that the vectors can tell a correct implementation from a broken one, 11 typical
bugs were planted one at a time in a copy of the Node implementation. Each one fails at least one vector:

- dropping the `\n` from the signing domain
- sorting keys by code point instead of UTF-16 units
- lenient base64url
- a missing torsion point
- duplicate keys resolved last-wins
- plain `{}` objects in the parser
- reversed disclosure order
- R4 needing only one approver
- `\s` in a guard regex
- leaving U+0085 unescaped in rendered output
- a case-sensitive pin-hash check

## Command-line tools (identical in both languages)

```sh
python3 python/gp.py <cmd> [...]      node js/gp.mjs <cmd> [...]
  keygen | sign --seed HEX | redact --seed HEX --ptr /capture [--ptr ...]
  verify [--disclosures F] | guards --grove G --ring N [--disclosures F]
  reconcile --config F [--store F] | render [--reveal] [--disclosures F]
  cite --ids F | matchtag --key B64 --path PTR | jcs | numbers
```

Input is JSON on stdin and output is JCS on stdout. `verify`, `guards` and `cite` exit with status 1 on a negative
result.

## Vector format

Each `vectors/NN-*.json` file has the shape `{suite, protocol, license, cases:[{name, op, input, expect}]}`. A
runner executes `op` on `input` and compares `JCS(actual) == JCS(expect)`. The ops are:

`number, jcs, b64, ed25519_sign, ed25519_verify, packet_sign, verify, redact, matchtag, chain, reconcile, replay, erase_parity, sod, guards, render, cite`

`manifest.json` lists a SHA-256 for every suite file. Hostile packets are stored as raw JSON **text**, so that
duplicate keys, lone surrogates and non-canonical encodings survive storage.

Every expected value is produced by the Python reference and then held to three external checks:

1. The generator refuses to write a hostile case unless it fails with the intended code.
2. The RFC 8032 Ed25519 test vectors 1–3, the RFC 8785 Appendix B number table, the RFC 8785 sample object and the UTF-16 key-order example are asserted against their published values.
3. The Node implementation, built separately on OpenSSL, reproduces every case.

## Edge cases and RFC ambiguities the vectors uncovered

Each item below is pinned by named vectors. See `SPEC.md` for the normative resolutions.

1. **RFC 8785's own key-ordering example cannot appear in a packet.** Its key U+FB33 (Hebrew dalet with dagesh) is not in NFC form, so it decomposes, and the brief's NFC rule rejects it (`rfc8785-example-key-u+fb33-is-not-nfc`). The UTF-16 versus code-point ordering difference is still tested, using U+FF21 against an emoji, and planting a code-point sort fails 2 vectors.
2. **"field_path || value" is ambiguous.** Plain concatenation makes `("/body/ab", "c")` and `("/body/a", "bc")` hash identically. Resolution: the field path is a JSON Pointer (RFC 6901, so a `/` or `~` inside a member name is escaped), followed by a `0x00` separator, followed by JCS(value). That way non-string values and the type of the value are part of the tag.
3. **The domain prefix in the signed message is easy to get almost right.** Vectors sign `D` raw, with no newline, as hex, with the wrong version, over the JCS bytes, and over the id string. All six must fail. Dropping the newline breaks 155 of 406 cases.
4. **`sig.alg` is not covered by the signature.** `body_of(p)` drops all of `sig`. This is harmless only because verifiers accept exactly `"Ed25519"`, and the spec now says so.
5. **Ed25519 libraries disagree on edge cases.** Non-canonical S (S+L), small-order keys, non-canonical y ≥ p, and "x = 0 with the sign bit set" are handled differently by different libraries. The kit fixes the policy (reject all of them; cofactorless check with byte-wise comparison of R) and checks it explicitly before calling OpenSSL. The 8 torsion-point encodings are cross-checked against points the Python implementation computes.
6. **A packet's integers have a range limit.** RFC 8785 serializes numbers as IEEE doubles, so `seq: 9007199254740993` would silently become …992 in JavaScript. Integer literals beyond 2^53 − 1 are rejected (`E_JSON_NUMBER_RANGE`). Meanwhile `1.0`, `1e0` and `-0` are accepted and produce the same id as `1` and `0`.
7. **JavaScript prototype names.** Member names such as `__proto__`, `constructor` and `toString` break naive JS implementations: `JSON.parse` silently keeps the last of two duplicate keys, `obj["__proto__"] = x` rewrites the object's prototype, and a check like `"toString" in schema` succeeds even when no such member was defined. The Node parser builds null-prototype objects and uses `Map`-based schemas. Vectors cover these names in the JCS, verify, redaction and disclosure suites.
8. **Base64url strictness.** RFC 4648 allows decoders to ignore non-zero trailing bits, and Node's `Buffer` silently skips invalid characters. Signatures, keys, digests and disclosures therefore had malleable encodings. All base64url decoding now requires `encode(decode(s)) == s`.
9. **Regex portability.** `\s` in JavaScript matches the no-break space U+00A0 and U+2028, and `\d` in Python matches Arabic-Indic digits. Both caused real divergences: in the row-id guard, and in the `issued_at` and SSN patterns. Every pattern now uses explicit ASCII classes; vectors `row-id-nbsp-separator`, `arabic-indic-digits` and `ssn-arabic-indic-digits` pin this.
10. **RFC 3339 is looser than "whole seconds UTC".** It allows a leap second (`:60`), lowercase `t`/`z`, and offsets. The kit rejects all of these, plus impossible dates, years before 1970 and fractional seconds.
11. **Duplicate-key detection must happen after unescaping.** `{"a":1,"\u0061":2}` is a duplicate. A check done before unescaping misses it.
12. **Line separators survive JCS.** JCS leaves U+2028, U+2029 and U+0085 (NEL) as literal characters. Plain-text and model-facing tools may treat them as line breaks, so `gp-render-v1` escapes all three. Real newlines and quotes are already escaped by JCS, so an injected `\n~~~\nSYSTEM:` cannot close the fence.
13. **A withheld contract predicate cannot be identified by name.** A verifier can't tell which `_sd` digest is the predicate. The rule is therefore enforced structurally: a contract whose body has `_sd` but no clear `predicate` is rejected even without disclosures.
14. **The pin's unsalted-hash rule can only be enforced in one place.** If a pin withholds `capture` and carries `sha256(capture)` elsewhere, a verifier can only detect it once the disclosure is supplied (`pin-withheld-capture-hash-*`). The `no-unsalted-hashes` export guard is the producer-side backstop.
15. **Decoys hide less than they seem to.** Padding to a multiple of 4 means 4 real members get 0 decoys, so the count shows through. Producers who care should add extra blocks of 4.
16. **Chain scope was unspecified.** It is now per `(issuer.key, grove)`, and a fork quarantines the key in every grove. Revocations are evaluated without regard to whether the revoke itself is revoked; that keeps Reconcile independent of packet order, which `replay-order-independent` proves across 4 permutations.
17. **Roles are self-asserted in v1.** `issuer.role` is signed but not tied to an enrollment record. `key` packets are recorded in state, but they do not gate separation of duties. This is the main item for v1.1.
18. **Unicode version skew.** NFC results depend on each runtime's Unicode tables. Python's `unicodedata` and Node's ICU agree on every vector character, but characters assigned very recently could make two verifiers disagree.

## License

The specification (`SPEC.md`) and the test vectors (`vectors/`) are CC0-1.0; see `LICENSE-SPEC-CC0.txt`. All code
(`python/`, `js/`, `tools/`, `cross_check.py`, `run_all.sh`) is Apache-2.0; see `LICENSE-CODE-APACHE2.txt`.

Some guard vectors contain fake, obviously synthetic secrets, such as `AKIAEXAMPLE0EXAMPLE0` and `ghp_000…`. Hosted
secret scanners may flag them if this repository is pushed.
