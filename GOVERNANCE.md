# Governance & Anti-Capture Charter

**Common Ground** exists so no single person, company, or foundation can capture, enclose, or paywall the open protocol connecting personal Gardens and private Groves.

This document defines how **The Forest** stays unowned after release.

---

## 1. Irrevocable Licensing, Patent Promise, and DCO

* **Specifications, test vectors, and documentation (`spec/`, `conformance/*/vectors/`, `*.md`)** are dedicated under **[CC0-1.0](LICENSE-SPEC)** (no copyright restrictions). Published versions cannot be revoked or relicensed.
* **Patents:** Because CC0-1.0 Section 4(a) does not waive patent rights, every contributor also grants the irrevocable patent non-assertion promise in **[PATENTS.md](PATENTS.md)** covering any implementation of `RFC-0001`.
* **Reference runners and scripts** are licensed under **[Apache-2.0](LICENSE-CODE)**.
* **No CLA; DCO sign-off required.** There is no Contributor License Agreement handing exclusive rights to any party. Every commit must include a Developer Certificate of Origin sign-off (`git commit -s`), confirming the author has the right to contribute inbound = outbound under `CC0-1.0` / `PATENTS.md` (docs/spec/vectors) and `Apache-2.0` (code).

---

## 2. Role-Based Conformance & The Five Invariants

The names ("Common Ground", "The Forest", "The Garden", "Grove") are not trademarked and cannot be enforced legally. **What identifies a conforming implementation is the vector-set SHA-256 hash in [`CONFORMANCE-HASHES.md`](CONFORMANCE-HASHES.md), not the name.**

Packet-level rules and app-level behavior are verified differently:
* **Packet verification (mechanically testable):** Passing every test vector proves an implementation parses, canonicalizes, signs, verifies, and renders `grove-packet.v1` bytes identically.
* **App behavior (code-auditable):** Invariants 1, 2, and 5 below describe how an application behaves around keys and UI; a fork that removes an Export Gate or wires a click-bot still emits valid packet bytes. Those invariants can only be checked by reading the app's source code.

Because a pure verifier library has no UI, conformance is claimed **per role**, always naming the exact vector-set SHA-256 hash(es) passed (for example: `grove-packet.v1 Verifier, Draft 0.2 vectors v1.1+v1.2 (sha256:..., sha256:...)`):

* **Verifier:** Parses and verifies packets; passes 100% of the named vector set(s).
* **Sender (a Garden):** Verifier + Invariants 1, 2, and 5.
* **Receiver (a Grove):** Verifier + Invariants 3, 4, and 5.

### The Five Invariants

1. **Private context stays in the Garden.** Nothing leaves a person's local workspace via silent sync.
2. **Every crossing passes a mechanical Export Gate.** Text guards run first, side effects are stated plainly, and aborting creates no packet and writes nothing to the outbox.
3. **Counts and checks are plain code.** Reconciliation, manifests, and replay produce byte-identical output with AI turned off.
4. **Contradictions cannot be hidden.** When a manual field check disagrees with an automated result or claim, every role view surfaces the disagreement; open-world absence ("not detected") never authorizes destructive actions.
5. **Accountability lands on a person.** Conforming apps do not hand private signing keys, approval controls, or silent production writes to an AI model. *(The wire format binds every signature to an enrolled member's key; keeping models off the Approve button is an app-level commitment.)*

---

## 3. Permanent `v1` Freeze & Post-Freeze Errata (`RFC-0001` §13.3)

`RFC-0001` Draft 0.2 is a pre-freeze candidate. Once:

1. **Two independent implementations** (written by separate authors directly from the spec) pass 100% of the conformance vector sets, and
2. **One private Grove pilot** replays cleanly end-to-end,

`grove-packet.v1` **freezes permanently**. Frozen wire rules are never mutated in place.

* **Post-freeze security/regression vectors** never silently mutate an already-hashed vector set; they ship as a new named set (`v1-errata-1`, `v1-errata-2`, …) with its own SHA-256 in `CONFORMANCE-HASHES.md`, so existing conformance claims remain valid and auditable.
* **Breaking wire changes** must ship as a new protocol version (`v2`).

---

## 4. Zero Central Infrastructure & Mirror Rights

This project must never depend on a central server, single DNS domain, or proprietary package registry:

* Reference runners use only Python 3.9+ stdlib and Node 18+ built-ins.
* Federation uses explicit per-Grove allow-lists rather than a central root directory.
* **Mirrors are encouraged.** Anyone may mirror this repository to another Git host or offline archive. Because conformance claims name vector-set SHA-256 hashes rather than a single repo URL, mirrors and forks stay objectively comparable.

---

## 5. Stewards, Not Owners

Maintainers act as **stewards** whose scope is narrow:

1. Keep `verify.py` and CI green across Linux, macOS, and Windows.
2. Reject pull requests that add real personal data, proprietary names, external core dependencies, missing DCO sign-offs, or breaks to the five invariants.
3. Review spec clarifications openly via Pull Requests and Discussions.

**Transparent co-steward path:** At v0.1 launch there is one founding steward, and merges are their call. Any contributor who ships an independent conforming implementation (or maintains sustained, high-signal review work) may request co-steward status publicly in Discussions; if they are not added or given a public written reason within 30 days, that refusal stays on the public record.

**Continuity & succession:** Once two or more stewards are active, `main` moves to two-person review (green CI plus a second steward's approval). If all active stewards go unresponsive for 90 consecutive days, the community is explicitly blessed to continue development from a clean community fork under the same `CC0-1.0` / `PATENTS.md` / `Apache-2.0` terms, publishing new vector-set hashes cleanly.
