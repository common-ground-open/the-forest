# The Forest

**The Forest is a public-domain wire spec and test suite, not a runnable team app.** It defines `grove-packet.v1` (`RFC-0001`)—an LLM-agnostic, Ed25519-signed packet format for moving human-approved notes and decisions from one person's offline workspace into any team's own records, so no AI vendor owns your receipts.

*Nurture your garden (personal). Tend your grove (team). Steward the forest (public) — on Common Ground.*

**Common Ground** is the umbrella project:
* **The Garden (personal)** — The runnable offline personal app, in the companion [`the-garden`](https://github.com/common-ground-open/the-garden) repository (`the-garden.html`). **If you want to try something in your browser right now, start there.**
* **A Grove (team)** — Any private team system that accepts and verifies `grove-packet.v1` packets inside an organization's own walls, leaving existing tools (**the Hands**) in charge of real records. **There is no turnkey Grove app yet**—a team that wants one today builds or adapts its own system against `RFC-0001`.
* **The Forest (public)** — This repository. The public-domain wire spec (`CC0-1.0`), patent non-assert (`PATENTS.md`), test vectors (`CC0-1.0`), and zero-dependency Python/Node conformance runners (`Apache-2.0`).

Three plain rules guide conforming implementations:

1. **Private context stays local.** A Garden does not silently sync raw notes or drafts to a team.
2. **Counts and checks are plain code.** Same input, same output, zero model calls; external systems of record are never silently overwritten.
3. **Accountability lands on a person.** Every packet is signed by an enrolled member's device key; AI is optional and read-only.

### What This Does Not Do

* **It cannot prove a human pressed Approve.** A signature proves which enrolled key signed, nothing more. If someone wires an AI agent to click Approve in their Garden, the packet bytes look identical. What the protocol guarantees is that every signature traces back to one enrolled person—so *"the AI did it"* is never an excuse. *"Humans sign, AI drafts"* is an app-level commitment verified by inspecting code, not something the wire format can detect.
* **There is no Grove app yet.** This repo is the packet spec and its conformance suite. `the-garden` is the only runnable app today.
* **It is not frozen yet.** `RFC-0001` is Draft 0.2 until two independent implementations pass the full vector suite and one private Grove pilot replays cleanly.
* **Image redaction is manual.** Export guards check text fields only. Text inside screenshots is protected only if you paint over it in your Garden.

Read [`MANIFESTO.md`](MANIFESTO.md) for the short rationale and [`GOVERNANCE.md`](GOVERNANCE.md) for the anti-capture charter.

---

## One Concrete Example (Start to Finish)

Suppose you are investigating a 5-seat invoice mismatch or vendor dispute and want AI to help you think—without leaking internal screenshots into a cloud chat or losing track of who actually signed off.

1. **Work privately in [`the-garden.html`](https://common-ground-open.github.io/the-garden/) (zero network):** Paste your screenshots, paint burn-in black boxes over emails/IPs/tokens (actual pixels overwritten, PNG metadata stripped), record options `a / b / c`, and leave your private `rationale` withheld.
2. **Cross the Export Gate:** `secret-lint` blocks stray emails/tokens/IPs in text fields, then signs a portable `grove-packet.v1` JSON with your local Ed25519 key—with `rationale` hidden inside a decoy-padded `_sd` array:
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
3. **Draft with any AI, then check citations:** Copy the fenced `gp-render-v1` prompt (`rationale` shows `[withheld]`), paste it into any AI model, and paste the reply back into `the-garden.html`'s Citation Checker to flag invented or truncated packet IDs.
4. **Verify offline—no server trust required:** Hand `sample-decision-packet.json` to a teammate or auditor. Even a compromised server cannot quietly change `"chosen": "b"` to `"a"` without breaking verification. Try the live 30-second verification + 1-byte tamper demo in [`examples/garden-to-forest/`](examples/garden-to-forest/). If an auditor later needs your withheld `rationale`, export a selective-disclosure bundle and verify it inside `the-garden.html` without invalidating the original signature.

---

## Versions & What to Target

| Label | Status | Meaning |
|---|---|---|
| `Draft 0.2` | **Current spec** | [`spec/RFC-0001-grove-packet-v1.md`](spec/RFC-0001-grove-packet-v1.md), defining wire format `grove-packet.v1` (Q1–Q8 resolved; pre-freeze candidate). |
| `conformance/v1.1` | **Target (Draft 0.2 core)** | Core Draft 0.2 test suite (`345` checks, `127` cross-checks): Keeper-enrolled roles (rejects `issuer.role`), K1 liveness, multi-device SoD, NUL-framed match-key epochs, strict JSON/base64url/time/Ed25519 §4.7, `gp-render-v1`, and CLI portability. |
| `conformance/v1.2` | **Target (Draft 0.2 delta)** | Covers the remaining core Draft 0.2 subsystems (`1,069` checks, `628` cross-checks): fork quarantine (`15`), `gp-pred-v1` 10-detector catalog (`16`), Vault `AES-256-GCM` + NIST CAVP (`17`), and RFC 9162 Merkle Ring 2 proofs (`18`). |
| `conformance/checks` | **Invariant regressions** | Standalone regression checks for §4.9 rejected-packet replay & K1 liveness (`4/4`), `claim_status` probe findings (`16/16`), and `examples/mini-grove/` context-escaping & reconciliation (`12/12` + `8/8`). |
| `conformance/v1.0` | **Legacy archive (Draft 0.1)** | Historical Draft 0.1 suite (`406` cases, `165` cross-checks). Precedes removal of `issuer.role` and Draft 0.2 error-code normalization, so **it conflicts with `v1.1`/`v1.2`**. Kept for reference only. |

**New Draft 0.2 implementations should target `conformance/v1.1` + `conformance/v1.2` + `conformance/checks` (not legacy `v1.0`).** Exact SHA-256 hashes for all vector sets live in [`CONFORMANCE-HASHES.md`](CONFORMANCE-HASHES.md).

---

## How One Person Can Help

You do not need to be a cryptographer to help—open standards improve when real people test them against real work.

1. **Try the personal app (5 minutes, no coding):**
   Open `the-garden.html` in the companion [`the-garden`](https://github.com/common-ground-open/the-garden) repository and walk through the sample board. Open an Issue or [Discussion](https://github.com/common-ground-open/the-forest/discussions) for anything confusing or clunky.
2. **Pressure-test the docs (15 minutes):**
   Read [`MANIFESTO.md`](MANIFESTO.md) or [`spec/RFC-0001-grove-packet-v1.md`](spec/RFC-0001-grove-packet-v1.md). Flag jargon, missing edge cases, or real-world questions about how this fits your team or community.
3. **Run the suite or build a verifier (developers & security reviewers):**
   Run `verify.py` below, try to break a rule, or write an independent implementation in Rust, Go, Zig, Swift, or C# toward the permanent `v1.0` freeze (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).

---

## Run the Test Suite

No packages to install. Requires Python 3.9+ and Node 18+ (CI tests on Python 3.12 and Node 22 across Linux, macOS, and Windows).

```sh
python3 verify.py          # Linux / macOS
py -3 verify.py            # Windows
```

`verify.py` checks all vector-set SHA-256 hashes against [`CONFORMANCE-HASHES.md`](CONFORMANCE-HASHES.md), runs the full Draft 0.2 suites (`conformance/v1.1/`: `344` checks + `127` cross-checks; `conformance/v1.2/`: `1,069` checks + `627` cross-checks) plus the legacy Draft 0.1 regression suite (`conformance/v1.0/`: `406` checks + `165` cross-checks) through both Python and Node. *(Note: the Python and Node runners were written together—they prove cross-runtime parity, not independent authorship.)*

---

## Architecture at a Glance

```mermaid
flowchart TD
    Forest["THE FOREST (Public Standard)\nRFC-0001 Signed Packets · RFC-0002 Intake Profiles"]

    subgraph Personal ["PERSONAL DESKS (The Garden · Offline)"]
        G1["Inventory Lead's Garden\nRedact & sign locally"]
        G2["Finance Lead's Garden\nRedact & sign locally"]
    end

    subgraph Hands ["EXISTING TOOLS (The Hands · Read-Only Exports)"]
        H1["assets.csv\norg.inventory"]
        H2["purchase_orders.csv\norg.procurement"]
        H3["tickets.csv\norg.ticketing"]
    end

    subgraph Grove ["A PRIVATE GROVE (Self-Hosted Inside Org Walls · Reference Demo Only)"]
        V["1. Verify Ed25519 Signatures\n& Chain (RFC-0001)"]
        S["2. Sniff Headers & Enforce\nHuman-Confirmed Maps (RFC-0002)"]
        R["3. Deterministic Reconciliation\nSurface Contradictions (Zero LLM)"]
    end

    AI["ORG'S OWN COMPUTE (Optional · Read-Only)\nOllama / Azure OpenAI / Bedrock / Any LLM\nNo signing keys · No write access"]

    Forest -. "open wire spec & profiles" .-> Grove
    G1 -- "signed grove-packet.v1" --> V
    G2 -- "signed grove-packet.v1" --> V
    H1 --> S
    H2 --> S
    H3 --> S
    V --> R
    S --> R
    R -- "fenced clean context" --> AI
    AI -. "drafts + cited packet IDs\nback to human approval" .-> G2
```

> **Status check:** `the-garden.html` is the runnable personal app today. There is **no turnkey Grove server yet**—[`examples/mini-grove/`](examples/mini-grove/) ships both a zero-dependency reference CLI (`mini_grove.py`) and an offline single-file browser demo ([`mini-grove.html`](examples/mini-grove/mini-grove.html)) showing how a workspace starts from a single seed and grows branch-by-branch as individuals or teams drop CSVs and signed packets.

---

## Repository Map

| Path | What it is | License |
|---|---|---|
| [`MANIFESTO.md`](MANIFESTO.md) | Plain-English rationale for Garden, Grove, Forest, and Hands | CC0-1.0 |
| [`GOVERNANCE.md`](GOVERNANCE.md) | Anti-capture charter: role-based conformance, No-CLA, freeze rule, continuity | CC0-1.0 |
| [`PATENTS.md`](PATENTS.md) | Irrevocable patent non-assert covering implementations of `RFC-0001` | CC0-1.0 |
| [`CONFORMANCE-HASHES.md`](CONFORMANCE-HASHES.md) | Canonical SHA-256 hashes of every vector file and vector set | CC0-1.0 |
| [`spec/RFC-0001-grove-packet-v1.md`](spec/RFC-0001-grove-packet-v1.md) | `RFC-0001: grove-packet.v1` Draft 0.2 (Pre-Freeze Candidate) | CC0-1.0 |
| [`spec/RFC-0002-grove-intake-profiles.md`](spec/RFC-0002-grove-intake-profiles.md) | `RFC-0002: grove-intake.v1` Draft 0.1 (Generalized Org CSV/JSON Intake Profiles) | CC0-1.0 |
| [`conformance/v1.1/`](conformance/v1.1/) & [`v1.2/`](conformance/v1.2/) | **Draft 0.2 target** test vectors (`CC0-1.0`) + Python & Node runners (`Apache-2.0`) | CC0-1.0 / Apache-2.0 |
| [`conformance/v1.0/`](conformance/v1.0/) | Legacy Draft 0.1 archive vectors (`CC0-1.0`) + runners (`Apache-2.0`) | CC0-1.0 / Apache-2.0 |
| [`examples/garden-to-forest/`](examples/garden-to-forest/) | Real packet exported from `the-garden.html` + 1-byte tamper verification demo | CC0-1.0 |
| [`examples/forest-seed/`](examples/forest-seed/) | Double-click zero-dep starter seed (`Start Seed.bat` / `Start Seed.command`, local SQLite, 1-click Ollama / LM Studio / OpenRouter read-only presets) | Apache-2.0 |
| [`examples/mini-grove/`](examples/mini-grove/) | Zero-dep `RFC-0002` reference demo (`mini_grove.py` CLI + `mini-grove.html` growing org-tree browser demo) | Apache-2.0 / CC0-1.0 |
| [`SECURITY.md`](SECURITY.md) & [`CONTRIBUTING.md`](CONTRIBUTING.md) | Threat boundaries, Ed25519 policy, DCO, and how to contribute | CC0-1.0 |
| [`verify.py`](verify.py) | Cross-platform verification script | Apache-2.0 |

---

## FAQ

* **Is this an Active Directory forest?** No. **The Forest** has no central root, no shared tenant, and no central directory. It is an open wire format connecting independent Gardens and independent Groves.

## Licensing

* **Specs, test vectors, and docs:** [`CC0-1.0`](LICENSE-SPEC) (no copyright restrictions) plus the patent non-assertion promise in [`PATENTS.md`](PATENTS.md).
* **Reference runners and scripts:** [`Apache-2.0`](LICENSE-CODE).

All sample names, domains (`example.invalid`), IPs (`TEST-NET`), and test keys are synthetic. Never reuse test keys in production.
