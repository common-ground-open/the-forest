# Security Policy & Threat Model

**The Forest** (`RFC-0001: grove-packet.v1` and its dual-language conformance suites) enforces wire rules mechanically in plain code rather than prompt instructions. This document states what the protocol and reference runners verify today, what they explicitly do *not* protect against, and how to report issues.

## Core Security Rules

1. **Zero network calls, zero external packages.** Reference verifiers and runners use only Python 3.9+ standard library and Node 18+ built-in modules.
2. **Strict canonical wire parsing (`RFC-0001` §4.1–§4.6).** Rejects duplicate JSON keys, non-NFC Unicode keys, non-canonical base64url, leap seconds, timestamp offsets, and integers above `2^53 - 1` with deterministic error codes.
3. **Ed25519 acceptance policy (`RFC-0001` §4.7).** Verifiers enforce, in order: (1) canonical 32-byte encoding of public key `A` (`y < p`, valid curve point, rejecting non-canonical `x = 0` with sign bit set), (2) reject all eight small-order public keys (`[8]A != identity`), (3) 64-byte signature with `S < L` (prevents signature malleability), and (4) cofactorless equation `[S]B - [k]A == R`. This is stricter than baseline RFC 8032; vectors in `conformance/v1.0/vectors/03-ed25519.json` and `conformance/v1.1/vectors/14-cli-portability.json` pin each case.
4. **Person-bound roles, revocation, and rotation (`RFC-0001` §6).** Roles come strictly from enrollment packets signed by a **Keeper** (the protocol role inside a Grove trusted to enroll members and devices—unrelated to this repository's open-source stewards). Separation-of-duties rules (`R1–R4`) compare canonical `member_id` across all of a person's devices. Device key retirement, backdated `key_compromise` taint windows, and key rotation are specified in `RFC-0001` §6.4–§6.5.
5. **Safe model rendering (`gp-render-v1`).** Escapes control characters (`U+0085`, `U+2028`, `U+2029`, etc.) and bidirectional override controls (`U+202E`, etc.) so untrusted packet strings cannot break out of quoted blocks.

## Known Limits

* **Signature proves key possession, not human attention:** A valid signature proves which enrolled device key signed a packet; it cannot detect whether an automated agent clicked Approve on the user's machine. Accountability still lands on that enrolled member.
* **Pure-Python Ed25519 timing:** The zero-dependency Python Ed25519 implementation matches RFC 8032 vectors byte-for-byte, but is **not constant-time**. Use a vetted constant-time implementation for exposed multi-tenant signing services.
* **Compromised operator host:** If malware already runs as the operator's OS user, no user-space verifier can prevent local key theft.
* **Append-only storage:** Hash chains detect history rewrites after the fact; preventing silent truncation requires off-host append-only or write-once backup storage.
* **Pre-freeze status:** `RFC-0001` is Draft 0.2 until two independent implementations pass 100% of the conformance vector sets (`§13.3`).

## Reporting a Vulnerability

1. **Never include real personal or organizational data** in reports or proof-of-concept packets. Use synthetic fixtures (`example.invalid`, `TEST-NET` IPs, tree-named members).
2. Open a private GitHub Security Advisory (preferred) or file a minimal synthetic reproduction vector.
3. Every verified wire vulnerability ships with a permanent regression vector (in a new versioned `v1-errata-N` set after freeze so existing vector-set hashes stay immutable).
