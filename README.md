# The Forest

> **Consolidated into [`common-ground-open/common-ground`](https://github.com/common-ground-open/common-ground).**
> Active development now lives in the single flagship **`common-ground`** repository (plain-English MCP server for OpenCode / Open WebUI / Claude Desktop, built-in local workspace, demo packs, and `RFC-0001` / `RFC-0002` specs). This repository remains preserved as the read-only `v1.0`–`v1.2` conformance vector archive.

**If you use AI at work, you have already had to decide what is safe to paste into it and where the results should live.**

This repository solves one piece of that problem well: **proving who signed a decision, that nobody changed it afterward, and hiding private reasoning until you choose to reveal it.** It holds the public-domain wire spec (`RFC-0001: grove-packet.v1`), its test vectors (`CC0-1.0`), patent non-assert (`PATENTS.md`), and zero-dependency Python and Node verifiers (`Apache-2.0`).

*Nurture your garden (personal). Tend your grove (team). Steward the forest (public) — on Common Ground.*

---

## Start Here: 30-Second Offline Verification Demo

Want to see the core guarantee before reading any spec? Run the 1-byte tamper demo in [`examples/garden-to-forest/`](examples/garden-to-forest/)—zero installs, Python 3.9+ or Node 18+:

```sh
# 1. Verify a real signed packet -> exit 0 ("ok gp1:sha256:1ac5b446...")
python3 conformance/v1.1/python/gp_cli.py verify \
  --pub=NMooYFQM1tCW6KxreUrCw_TwxxCWlQAcffq2GuRVZPg \
  < examples/garden-to-forest/sample-decision-packet.json

# 2. Verify a copy with one byte flipped ("chosen": "b" -> "a") -> exit 1 ("E_ID")
python3 conformance/v1.1/python/gp_cli.py verify \
  --pub=NMooYFQM1tCW6KxreUrCw_TwxxCWlQAcffq2GuRVZPg \
  < examples/garden-to-forest/tampered-decision-packet.json
```

How that packet gets created in practice:

1. **Work privately offline in [`the-garden.html`](https://common-ground-open.github.io/the-garden/) (companion [`the-garden`](https://github.com/common-ground-open/the-garden) repo):** Paste screenshots, paint solid black boxes over sensitive fields (actual pixels overwritten, PNG metadata stripped), record options `a / b / c`, and keep your private `rationale` withheld.
2. **Sign a portable packet at the Export Gate:** `secret-lint` blocks stray emails, tokens, and IPs in text fields, then signs a `grove-packet.v1` JSON with your local Ed25519 key—with `rationale` committed inside a salted `_sd` array:
   ```json
   {
     "gp": "grove-packet.v1",
     "kind": "decision",
     "issuer": { "key": "ed25519:NMooYFQM1tCW6KxreUrCw_TwxxCWlQAcffq2GuRVZPg" },
     "chain": { "seq": 0, "prev": null },
     "body": { "question": "How should we resolve the 5-seat invoice mismatch on renewal #4082?", "chosen": "b", "decided_at": "2026-12-12T18:00:00Z", "_sd": ["...4 digests..."] },
     "id": "gp1:sha256:1ac5b446cd36aa3386391c63d03b0ee4324c549fd4c068bd61b4ed4555c13670",
     "sig": { "alg": "Ed25519", "value": "..." }
   }
   ```
3. **Draft with any AI, then check citations:** Copy a fenced `gp-render-v1` block (`rationale` renders as `[withheld]`) into whichever LLM you already use, then paste the reply back into `the-garden.html` to flag invented or truncated packet IDs.
4. **Verify offline—no server trust required:** Hand `sample-decision-packet.json` to a teammate or auditor. Nobody can quietly change `"chosen": "b"` to `"a"` without breaking verification. Later, you can reveal the withheld `rationale` in a selective-disclosure bundle without invalidating the original signature.

---

## Names & What Exists Today

| Name | Plain-English meaning | Exists today? |
|---|---|---|
| **The Garden** | Personal workspace (just me): ships as a **Live Local App** (`node app/server.mjs` with Ollama/LM Studio auto-detect, BYO API keys, and opt-in Add-ons) plus the zero-network **Offline Air-Gap Edition** (`the-garden.html`). | **Yes** ([`the-garden`](https://github.com/common-ground-open/the-garden) repo & [live air-gap file](https://common-ground-open.github.io/the-garden/)) |
| **The Forest** | This repo: public-domain packet spec (`RFC-0001`), CSV intake profile draft (`RFC-0002`), test vectors, and Python/Node runners. | **Yes** (Draft 0.2 pre-freeze) |
| **A Grove** | A separate shared workspace (me & others—from two collaborators up to an enterprise org) that adds **`＋ Tenders`**, verifies packets, and reconciles read-only exports. | **Yes (v0.1)** ([`the-grove`](https://github.com/common-ground-open/the-grove) repo; standalone intake demo in [`examples/mini-grove/`](examples/mini-grove/)) |
| **The Hands** | Existing systems of record (inventory, procurement, ticketing). Groves read exports; Hands stay in charge of writes. | Existing org tools (external) |
| **Keepers / Vault** | Optional multi-person key governance and encrypted disclosure storage for department-scale teams. | **Spec & vectors only** (extension) |
| **Rings 0–3** | Deployment stages from Solo (`Ring 0`) to Team Pilot (`Ring 1`), Department (`Ring 2`), and Federated (`Ring 3`). | Ring 0 (`the-garden`) & Ring 1 starter (`the-grove` v0.1) built; Rings 2–3 spec/demo only |

---

## What This Guarantees (and What It Does Not)

* **Guarantees:** Offline Ed25519 verification of who signed a packet and that its bytes were not altered; selective withholding (`_sd`) of private reasoning; deterministic plain-code verification with zero AI in the trust loop.
* **Cannot prove a human clicked Approve:** A signature proves which enrolled key signed, nothing more. If someone wires a bot to press Approve, the bytes look identical. What the protocol guarantees is accountability back to one person's key—so *"the AI did it"* is never an excuse.
* **Image redaction is manual:** Text guards check text fields only. Pixels inside screenshots are protected only where you paint over them in your Garden.
* **Not frozen yet:** `RFC-0001` is Draft 0.2 until two independent implementations pass **`v1 Core`** (below).

---

## Why Not Existing Formats?

`RFC-0001` reuses standard primitives—Ed25519 (RFC 8032), JCS (RFC 8785), and SD-JWT disclosure arrays (RFC 9901)—rather than inventing new cryptography. Why a small packet envelope instead of using one of these directly?

| Existing option | What it does well | Why it wasn't enough on its own |
|---|---|---|
| **SD-JWT (RFC 9901)** | Selective disclosure of claims inside compact tokens | Built for JOSE/JWT issuer-to-verifier identity claims with algorithm agility (`alg` switching) and base64url header wrappers. `grove-packet.v1` fixes one suite (Ed25519 + SHA-256), keeps plain readable JSON via JCS, and adds a single-hash ID + per-device chain + safe LLM rendering (`gp-render-v1`). |
| **W3C Verifiable Credentials** | Expressive cross-org identity claims | Brings JSON-LD / RDF / DID ecosystems and heavy resolver stacks. Our goal is a spec a single developer can verify offline in a weekend with zero third-party packages. |
| **Signed Git commits** | Tamper-evident history for developer repos | Tied to Git repositories and GPG/SSH workflows, with no native field-level withholding (`_sd`) for sharing a decision while keeping private rationale out of the shared record. |
| **Ticket / SaaS audit logs** | Easy inside one vendor tool | Trust stops at the server admin or SaaS vendor; records aren't portable across tools or verifiable offline once exported. |

---

## Milestones & Core vs. Extensions

Development runs in short, problem-first cycles—one user problem per milestone, shipping something concrete before moving on. **`v1 Core` (Milestones 1–2)** is intentionally small so an independent developer can implement it in a weekend; later tiers are **named optional extensions** held until real usage justifies them.

| # | User problem | Ships | Status | Suite / Spec |
|---|---|---|---|---|
| **1** | *"Who decided this, and was it changed?"* | Packet envelope, JCS digest ID, strict Ed25519 signing & offline verification | **Done (v1 Core)** | `RFC-0001` §3–4, `conformance/v1.1` (`14`), `examples/garden-to-forest/` |
| **2** | *"I can share the decision, not my private reasoning."* | Salted `_sd` commitments + selective disclosure verification + `gp-render-v1` | **Done (v1 Core)** | `RFC-0001` §5, §9.2, `conformance/v1.1` (`13`–`14`) |
| **3** | *"I want to use AI without leaking private data or locking in my files."* | Personal Garden app (`app/server.mjs` BYO-compute local app + `the-garden.html` offline air-gap edition) | **Built — current cycle** *(real weekly use & UX iteration)* | [`the-garden`](https://github.com/common-ground-open/the-garden) |
| **4** | *"My team needs to trust decisions from each other."* | Shared Grove app (`＋ Tenders`, cross-Tender Ed25519 verification), plus Keeper enrollment & separation-of-duties extension | **v0.1 starter built; Keeper/SoD in spec + vectors** | [`the-grove`](https://github.com/common-ground-open/the-grove), `RFC-0001` §6–7, `conformance/v1.1` (`12`–`13`) |
| **5** | *"Our tools disagree and nobody notices."* | Deterministic CSV intake (`RFC-0002`), schema-drift halt, zero-LLM reconciliation | **v0.1 reconciliation built; intake profile draft + demo** | [`the-grove`](https://github.com/common-ground-open/the-grove), [`RFC-0002`](spec/RFC-0002-grove-intake-profiles.md), [`examples/mini-grove/`](examples/mini-grove/) |
| **6** | *"Someone inside might cheat or tamper."* | Fork quarantine, Keeper quorum clearance, Vault `AES-256-GCM`, 10-detector catalog | **Extension (held for pilots)** | `conformance/v1.2` (`15`–`17`) |
| **7** | *"Outsiders need to audit our log."* | RFC 9162 Merkle inclusion & consistency proofs, co-signed checkpoints | **Extension (held for pilots)** | `conformance/v1.2` (`18`) |

> **Freeze rule (`RFC-0001` §13.3):** **`v1 Core` (Milestones 1–2)** freezes once two independent implementations pass the Core vectors—without waiting on Milestones 4–7. Fields needed by later extensions (`chain`, `audience.epoch`) are reserved in the envelope now so Core stays forward-compatible.

---

## Run the Test Suite

No packages to install. Requires Python 3.9+ and Node 18+ (CI tests on Python 3.12 + Node 22 across Linux, macOS, and Windows, plus a Python 3.9 / Node 18 floor job):

```sh
python3 verify.py          # Linux / macOS
python verify.py           # Windows
```

### Suite Directory Guide

| Directory | Tier | What it tests |
|---|---|---|
| `conformance/v1.1/` | **Draft 0.2 Core + Team Pilot** | `345` checks + `127` cross-checks: **`v1 Core`** (`14`: encodings, JCS, strict Ed25519, signing/verifying, `gp-render-v1`, CLI portability) plus **Team Pilot extension** (`12`–`13`: roles, SoD, match-key epochs). |
| `conformance/v1.2/` | **Draft 0.2 Dept/Audit Extensions (optional)** | `1,069` checks + `628` cross-checks: fork quarantine (`15`), 10-detector catalog (`16`), Vault `AES-256-GCM` (`17`), and RFC 9162 Merkle proofs (`18`). Held until real pilots need these threats. |
| `conformance/checks/` | **Invariant regressions** | Standalone regression checks for rejected-packet replay & K1 liveness (`4/4`), `claim_status` findings (`16/16`), and `examples/mini-grove/` escaping & reconciliation (`12/12` + `8/8`). |
| `conformance/v1.0/` | **Legacy Draft 0.1 archive (do not target)** | Historical Draft 0.1 suite (`406` checks + `165` cross-checks). Precedes Draft 0.2 changes and **conflicts with `v1.1`/`v1.2`**. Kept for historical reference only. |

*(Note: the Python and Node runners here were written together—they prove cross-runtime determinism, not independent authorship.)* Exact vector-set SHA-256 hashes live in [`CONFORMANCE-HASHES.md`](CONFORMANCE-HASHES.md).

---

## How One Person Can Help

1. **Try the 30-second verification demo:** Run the two commands at the top of this page, or open [`the-garden.html`](https://common-ground-open.github.io/the-garden/) for 5 minutes and report anything confusing in [Issues](https://github.com/common-ground-open/the-forest/issues) or [Discussions](https://github.com/common-ground-open/the-forest/discussions).
2. **Build an independent `v1 Core` verifier (weekend project):** Implement `RFC-0001` Core (`conformance/v1.1` vector `14` + `examples/garden-to-forest/`) in Rust, Go, Zig, Swift, or C# to help freeze `v1 Core` (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).
3. **Pressure-test the prose:** Read [`MANIFESTO.md`](MANIFESTO.md) or [`spec/RFC-0001-grove-packet-v1.md`](spec/RFC-0001-grove-packet-v1.md) and flag anything unclear or ambiguous.

---

## Repository Map

| Path | What it is | License |
|---|---|---|
| [`examples/garden-to-forest/`](examples/garden-to-forest/) | **Start here:** Real Garden packet + 1-byte tamper verification demo | CC0-1.0 |
| [`MANIFESTO.md`](MANIFESTO.md) | Plain-English rationale for Garden, Grove, Forest, and Hands | CC0-1.0 |
| [`spec/RFC-0001-grove-packet-v1.md`](spec/RFC-0001-grove-packet-v1.md) | `RFC-0001: grove-packet.v1` Draft 0.2 (`v1 Core` + optional extensions) | CC0-1.0 |
| [`spec/RFC-0002-grove-intake-profiles.md`](spec/RFC-0002-grove-intake-profiles.md) | `RFC-0002: grove-intake.v1` Draft 0.1 (CSV intake profiles — Milestone 5) | CC0-1.0 |
| [`conformance/v1.1/`](conformance/v1.1/) | Draft 0.2 **`v1 Core`** (`14`) + Team Pilot extension (`12`–`13`) | CC0-1.0 / Apache-2.0 |
| [`conformance/v1.2/`](conformance/v1.2/) | Draft 0.2 optional Department & Audit extensions (`15`–`18`) | CC0-1.0 / Apache-2.0 |
| [`conformance/checks/`](conformance/checks/) | Standalone protocol & example invariant checks | Apache-2.0 |
| [`conformance/v1.0/`](conformance/v1.0/) | Legacy Draft 0.1 archive (conflicts with Draft 0.2) | CC0-1.0 / Apache-2.0 |
| [`examples/mini-grove/`](examples/mini-grove/) | Optional `RFC-0002` reference demo (`mini_grove.py` CLI + `mini-grove.html`) | Apache-2.0 / CC0-1.0 |
| [`CONFORMANCE-HASHES.md`](CONFORMANCE-HASHES.md) | Canonical SHA-256 hashes of every vector file and vector set | CC0-1.0 |
| [`GOVERNANCE.md`](GOVERNANCE.md) & [`PATENTS.md`](PATENTS.md) | Anti-capture charter, freeze rule, and irrevocable patent non-assert | CC0-1.0 |
| [`SECURITY.md`](SECURITY.md) & [`CONTRIBUTING.md`](CONTRIBUTING.md) | Threat boundaries, Ed25519 policy, DCO, and how to contribute | CC0-1.0 |
| [`verify.py`](verify.py) | Cross-platform verification script | Apache-2.0 |

---

## FAQ

* **Is this an Active Directory forest?** No. **The Forest** has no central root, no shared tenant, and no central directory. It is an open wire format connecting independent Gardens and independent Groves.

## Licensing

* **Specs, test vectors, and docs:** [`CC0-1.0`](LICENSE-SPEC) plus the patent non-assertion promise in [`PATENTS.md`](PATENTS.md).
* **Reference runners and scripts:** [`Apache-2.0`](LICENSE-CODE).

All sample names, domains (`example.invalid`), IPs (`TEST-NET`), and test keys are synthetic. Never reuse test keys in production.
