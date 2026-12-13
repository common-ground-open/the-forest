# Contributing to The Forest

Contributions are welcome via GitHub Pull Requests. Every PR automatically runs `python3 verify.py` across Linux, macOS, and Windows before review.

## Highest-Impact Ways to Help

1. **Build an independent `grove-packet.v1` implementation (for `v1 Core` freeze)**
   - Implement a `v1 Core` verifier and CLI directly from [`spec/RFC-0001-grove-packet-v1.md`](spec/RFC-0001-grove-packet-v1.md) in a distinct language (Rust, Go, Zig, Swift, C#, etc.) without porting `conformance/v1.1/python` or `conformance/v1.1/js`.
   - Start with **`v1 Core`** (`conformance/v1.1/vectors/14-cli-portability.json`, `_sd` disclosure verification, and `examples/garden-to-forest/`), then opt into named extensions (`conformance/v1.1/vectors/` `12`–`13` for Team Pilot, `conformance/v1.2/vectors/` for Department & Audit) as needed, checking set hashes in [`CONFORMANCE-HASHES.md`](CONFORMANCE-HASHES.md). (`conformance/v1.0/` is a legacy Draft 0.1 archive—do not target it for new implementations.)
   - Open an Issue or PR for any spec ambiguity where two faithful readings emit different bytes or error codes.
2. **Add adversarial conformance vectors**
   - Try to break JCS canonicalization, base64url strictness, Ed25519 acceptance rules, selective disclosure, separation of duties, or `gp-render-v1` escaping.
   - Submit breaking inputs as minimal synthetic vectors.
3. **Improve plain-English clarity**
   - Flag confusing phrasing, undefined terms, or real-world edge cases in `README.md`, `MANIFESTO.md`, `GOVERNANCE.md`, or `RFC-0001`.

## Hard Contribution Rules

1. **Zero real data, zero PII, zero vendor/organization names.** Use synthetic fixtures only (`example.invalid`, `TEST-NET` IPs, tree-named members).
2. **Zero external dependencies in reference runners.** Python 3.9+ stdlib only; Node 18+ built-ins only.
3. **LF line endings and UTF-8 bytes.** All text files and CLI outputs use `\n` (LF) and UTF-8 for cross-OS byte parity.
4. **DCO sign-off on every commit (`git commit -s`).** No CLA is required; DCO sign-off confirms your right to contribute under `CC0-1.0` + `PATENTS.md` (specs/vectors/docs) and `Apache-2.0` (code).
5. **Verify locally before opening a PR.** Run `python3 verify.py` (or `py -3 verify.py` on Windows) and confirm exit code `0`.
