# RFC-0001: grove-packet.v1 — Garden & Grove Open Protocol

**Draft 0.2 — Pre-Freeze Candidate** · 2026-12-11 · Supersedes Draft 0.1
License: CC0-1.0 (this text and all test vectors). Reference code: Apache-2.0.
Authors: the grove-packet contributors.

## 0. Status, abstract and conventions

`grove-packet.v1` is a signed, hash-chained, selectively redactable JSON envelope. It carries one human-owned claim from a person's local workspace (the **Garden**) to a shared team workspace (the **Grove**), and between AI models. The claim can be a decision, a pin, evidence, a validation receipt, an intent, an approval or a key event. The private context that produced it does not travel with it.

Three rules hold the design together:

1. **Private context lives only in the Garden.** The Grove sees only what a human approved at an Export Gate.
2. **Existing tools stay the Hands.** They remain the systems of record. The Grove reconciles them deterministically and never silently overwrites them.
3. **Humans sign, models draft.** No AI model holds a signing key or an approval control, in either wing.

**Status.** Draft 0.2 resolves all open questions Q1–Q8 (including Q3 packet E2EE deferred to v2, Q6 per-Grove Ring 3 allow-list, and Q8 fork quarantine surviving self-rotation), accepts K1–K3 / compromise taint / bidi escaping / Vault AES-256-GCM as normative, removes self-asserted roles, and pins every wire rule that live conformance testing found ambiguous. It is a *pre-freeze candidate*: v1 freezes when two independent implementations pass every vector and one Ring 1 pilot replays cleanly (§13.3). The v1.1 Conformance Delta Pack ships alongside this draft.

**Conventions.** MUST, MUST NOT, SHOULD and MAY are used as defined in RFC 2119 and RFC 8174. JSON examples are illustrative; the normative rules are the text and tables, and byte-exact examples live in the test vectors. All examples use synthetic data (`example.invalid`, tree-named members).

| Term | Meaning |
|---|---|
| Garden | One person's local-first workspace. Principal: "I". |
| Grove | A shared reconciliation workspace for a team. Principal: "WE". |
| Hands | Existing apps that hold the real records and perform real actions. |
| Packet | One `grove-packet.v1` envelope with exactly one `kind`. |
| Member | A person in one Grove, named by an opaque per-Grove `member_id`. |
| Device | One installation that holds one signing key, named by `device_id`. |
| Gate | A mechanical consent step: Guards, then Side Effects, then Approve or Abort. |
| Disclosure | A salted triple that reveals one withheld field to a chosen recipient. |
| Epoch | A period during which one match key and one pack version are in force. |
| Vault | Grove-side key store, separate from the log and its backups. |
| Ring | A scope tier: Solo, Team Pilot, Appliance, Open Truth Fabric. |

### 0.1 Changes from Draft 0.1

| # | Area | Change | Section |
|---|---|---|---|
| C1 | Evidence tiers (Q1) | Contract, Probe and Field are now normative with fixed body shapes. | §10.1 |
| C2 | Predicates (Q2) | No expression language. `gp-pred-v1` selects one of 10 fixed deterministic detectors with closed parameters. The Draft 0.1 `expr` string is removed. | §10.2 |
| C3 | Erasure (Q4) | Crypto-shredding is per-disclosure data-key destruction, approved by an `erase` intent on `grove:vault` (R3). | §8.4 |
| C4 | Match tags (Q7) | Tag input is `pointer ‖ 0x00 ‖ JCS(value)` (NUL-framed). Draft 0.1 concatenated without a separator, which collides. | §8.2 |
| C5 | Match-key epochs (Q7) | Match keys rotate per pack version/epoch, live only in the Vault, are committed (not stored) in the log, and the old key is destroyed after re-tagging. Packets bind `audience.epoch`. | §8.3 |
| C6 | Roles (Q5) | `issuer.role` is **removed**. Roles come only from Keeper-signed enrollment bound to a device key. A packet carrying `issuer.role` is rejected (`E_ROLE_UNENROLLED`). | §6 |
| C7 | Devices (Q5) | One key and one export chain per device. A member may have many devices. Draft 0.1 "one key per person per Grove" is replaced by "one key per device per Grove". | §6.2 |
| C8 | Separation of duties | R1–R4 compare canonical `member_id`, never device keys. R3 now also covers `grove:vault`. New Keeper rules K1–K3. | §7.4 |
| C9 | Revocation | `key` op `retire` with `reason` `retired` or `key_compromise`; effect is per device from a log index, with a taint window for compromise. | §6.4 |
| C10 | Genesis | Signed genesis config declares Genesis Keepers and `keeper_quorum`; the Grove ID is its digest. | §6.1 |
| C11 | `sig.alg` | MUST equal the exact string `Ed25519`, because `sig` is outside the digest. | §4.6 |
| C12 | Ed25519 policy | Strict acceptance: canonical keys, no small-order keys, `S < L`, cofactorless equation. | §4.7 |
| C13 | Encoding profile | `gp-json-v1`: strict NFC (reject, never normalize on receipt), no lone surrogates, safe integers only, no duplicate keys, strict canonical base64url, whole-second `Z` times, no leap seconds. | §4.1–4.4 |
| C14 | Rendering | `gp-render-v1` is byte-specified and escapes U+2028, U+2029, NEL (U+0085), all C1 controls and bidi controls. | §9.2 |
| C15 | CLI portability | `--flag=value` always supported; raw UTF-8, LF-only output on every OS. | §9.3 |
| C16 | Error codes | A closed registry of reason codes and a fixed check order. | §11 |
| C17 | Log head and state | Log-entry hash chain and `gp-state-v1` projection are specified so replays compare byte-for-byte. | §4.10, §7.1 |
| C18 | Vendor neutrality | Draft 0.1's named providers, browsers and APIs are replaced by generic descriptions. | §2, §9.1 |

## 1. Motivation, goals and threat model

People now decide things alongside AI. The reasoning behind those decisions sits in vendor-owned chat logs or gets pasted into team tools with no record of who decided what. This protocol splits the problem in two: a private workspace keeps everything; a shared workspace receives only small, signed, human-approved claims.

**Goals.** G1 Portable verification: anyone with a packet and the issuer's public key verifies it offline. G2 Minimal disclosure: withheld fields stay bound by the signature and can be revealed later to a chosen party. G3 Vendor neutrality: "AI off" is a complete mode. G4 Determinism: the same accepted log and config always yield the same `state_hash`. G5 Tamper evidence: dropped, reordered or rewritten packets are detectable. G6 Mechanical consent: every boundary crossing has a recorded Gate. **G7 Bound authority (new):** every authority a packet exercises is traceable to Keeper-signed enrollment, never to a claim inside the packet.

**Non-goals.** Not a sync protocol (a Garden's private store is never replicated, not even to the same person's other devices). Not a chat protocol. Not a global identity system: `member_id` is opaque and per-Grove. Not a replacement for the Hands. Not transport encryption. No token, coin or consensus network.

### 1.1 Threat model

| Adversary | What it can do | Primary defense |
|---|---|---|
| Curious Grove operator | Reads everything sent to the Grove | Field redaction (§5); erasable fields reach the log only as match tags (§8) |
| Compromised Grove | Drops, reorders or invents records | Issuer signatures; per-device export chains; signed acks and checkpoints kept by Gardens (§4.9–4.10) |
| **Role spoofer (new)** | Signs a packet claiming a role it was never given | Roles exist only in enrollment; `issuer.role` is a hard reject (§6.3) |
| **Multi-device self-approver (new)** | Proposes on Laptop A, approves on Desktop B | R1–R4 compare `member_id` (§7.4) |
| **Rogue single Keeper (new)** | Grants itself or a sock puppet Keeper power | Keeper grants need a quorum of other Keepers (K2); the Keeper pool cannot drop below quorum (K3) |
| Equivocating member | Signs two packets at one chain position | Fork detection and key quarantine (§4.9) |
| Lost or stolen device | Holds a valid key | Per-device `retire`, including backdated compromise with a taint window; other devices keep working (§6.4) |
| **Match-key thief (new)** | Brute-forces low-entropy values from tags | Keys only in the Vault; per-epoch rotation; old keys destroyed after re-tag; erased values never re-tagged (§8.3) |
| **Cross-epoch replayer (new)** | Re-submits a packet under a newer epoch | `audience.epoch` is signed and must equal the active epoch (§8.3) |
| **Signature malleator (new)** | Re-encodes a valid signature or uses a small-order key | Strict Ed25519 policy, identical across implementations (§4.7) |
| **Encoding confuser (new)** | Exploits parser or platform differences (non-NFC, big integers, BOM, CRLF, code pages, `-`-prefixed arguments) | `gp-json-v1` profile and CLI rules (§4, §9.3), all with vectors |
| Prompt-injected model | Text in a packet tries to steer a model | Models hold no keys or approvals; packets reach models via `gp-render-v1` as quoted data (§9.2) |
| Compute provider | Keeps prompts it was told not to keep | Context-manifest Gate before any cloud call; retention promises recorded as policy claims, not proofs (§9.1) |
| Hostile script in the Garden | Calls the signing function | Non-extractable OS-keystore keys in native Gardens (standalone browser Gardens MUST document IndexedDB seed/backup exposure in `SECURITY.md`); signing needs a user gesture in an isolated Gate frame |

Residual risk, stated plainly: the protocol prevents accidental leakage, not deliberate exfiltration by the Garden's own owner. A single Keeper can still enroll a non-Keeper sock puppet; every enrollment is in the log and R4 counts members, but detection of that abuse is social, not cryptographic.

## 2. Architecture

The system has two wings and one door. The Garden has one principal and holds everything. The Grove has many principals and holds only packets and the state it reconciles from them. The Export Gate is the only door, and it opens outward only. What comes back (acks, receipts, disclosure requests) lands as data.

**Garden components.** A local store (an embedded database plus a file vault) that is never replicated or exported whole; a visual pinboard whose redaction burns pixels instead of overlaying them; keyboard-first decisions; one Consent Gate engine used for every side effect; a compute adapter with modes `none`, `local` and `zdr_cloud`; and a non-extractable Ed25519 key store. When `local` compute is used, the Garden SHOULD be served from the same loopback origin as the model server, because some browsers now gate loopback requests from public origins.

**Grove components.** Intake (checks and appends packets, or rejects them with a signed reason code), the append-only Grove Log, the Reconciler (a pure function over the log), read-only Hand adapters that emit `evidence` packets, the enrollment registry, and declarative `pack.v1` workflow packs.

| Ring | Who | Log | Hands | Separation of duties | Exit test |
|---|---|---|---|---|---|
| 0 Solo | 1 person | Export chain only | None | n/a | 4 weeks of weekly use; export audit finds no leaked fields |
| 1 Team Pilot | 3–12 people | Hash chain, signed daily checkpoint | Read-only, one flagship workflow | R1–R4, K1–K3 | Flagship replaces a manual report for 8 weeks; replay reproduces `state_hash` |
| 2 Appliance | A department | Merkle log with inclusion proofs | Read plus approved write intents | All rules | Outside auditor's replay matches; two independent implementations interoperate |
| 3 Open Truth Fabric | Many Groves | Public transparency log | None across Groves | Per Grove plus federation policy | Steady state |

## 3. Wire format

A packet is one JSON object with exactly one `kind`, signed by exactly one device key, addressed to exactly one Grove and one epoch. The top level is closed: unknown top-level members MUST be rejected (`E_SCHEMA`); the only extension point is `ext`.

### 3.1 Envelope

```json
{
  "gp": "grove-packet.v1",
  "id": "gp1:sha256:4b9e0c7d...",
  "kind": "intent",
  "issuer": { "key": "ed25519:-Q7eoYS9qNWdMCyRh4KH63Yul3YfL1HvwR15cVUIrCM" },
  "audience": { "grove": "grove:sha256:2b1340...", "ring": 1, "epoch": "ep-0001" },
  "issued_at": "2026-12-12T15:04:00Z",
  "chain": { "seq": 42, "prev": "gp1:sha256:77e0b2..." },
  "refs": [ { "rel": "based_on", "id": "gp1:sha256:c3d4e5..." } ],
  "body": { },
  "sd": { "alg": "sha-256" },
  "provenance": { "authored_by": "human", "gate": { "outcome": "approve", "consent": "per_item" } },
  "ext": { },
  "sig": { "alg": "Ed25519", "value": "base64url..." }
}
```

| Member | Req. | Rule |
|---|---|---|
| `gp` | Yes | Exactly `grove-packet.v1`. |
| `id` | Yes | `gp1:sha256:` + lowercase hex of D (§4.5). Never chosen by a person. |
| `kind` | Yes | A core kind (§3.2) listed in the Grove's genesis `kinds`, or `x-<reverse-dns>/<name>`. Unlisted kinds: `E_KIND`. |
| `issuer` | Yes | Closed object with exactly `key`: `ed25519:` + canonical base64url of the 32-byte public key. **No `role`, `member_id` or `device_id`**: those come from enrollment (§6). |
| `audience` | Yes | Closed: `grove` (the Grove ID, §6.1), `ring`, and `epoch` (the active epoch, §8.3). |
| `issued_at` | Yes | `gp-time-v1` (§4.4). Issuer-asserted; ordering uses the log, never this field. |
| `chain` | Yes | `seq` counts from 0 on this device's export chain and is **consumed by signing** (§4.9); `prev` is the previous accepted packet `id` on that chain, or `null` before any packet is accepted. |
| `refs` | No | Array of closed `{rel, id}` objects. Links by `id` only, never a URL, path or local row ID. |
| `body` | Yes | Kind-specific object (§3.3). May hold `_sd` arrays (§5). |
| `sd` | If any `_sd` | Exactly `{"alg": "sha-256"}`. |
| `provenance` | Yes | Object recording authorship and Export Gate metadata: `{ "authored_by": "human" \| "adapter", "gate"?: { "outcome": "approve", "consent": "per_item" \| "standing" }, "ai_assist"?: { "mode": "none" \| "local" \| "zdr_cloud", "model"?: string, "role": "draft" \| "summary" \| "redaction_suggestion" \| "none" } }` (§9.1). |
| `ext` | No | Keys MUST start with `x-`. Signed; ignored by receivers that do not understand them. |
| `sig` | Yes | Closed `{alg, value}`. Outside the digest (§4.6). |

Limits: 65,536 bytes for `JCS(packet)` (`E_SIZE`). Images travel as separate blobs addressed by SHA-256, up to 8 MiB each.

### 3.2 Core kinds and who may issue them

The core set is closed for v1. A new core kind needs a v1.x minor release with test vectors. "May issue" is checked against the **enrolled** roles of the signing device at the packet's log index (§6.3).

| Kind | Enrolled role required | Carries |
|---|---|---|
| `decision` | steward | Question, options, chosen option, optional withheld rationale |
| `pin` | steward | Region plus a burned-in export render, by hash |
| `evidence` | steward (tiers `contract`, `field`); verifier (tier `probe`) | One Contract, Probe or Field record (§10.1) |
| `receipt` | verifier | A validation verdict on a contract |
| `intent` | steward or keeper (approvals for `grove:config` / `grove:vault` require `keeper` under R3) | A proposed compare-and-set write, config change, quarantine clearance or erasure |
| `approval` | approver; keeper when the intent's `hand` starts with `grove:` | The Gate record for one intent |
| `revoke` | any enrolled role (issuer's own packets; Keepers for compromise) | Withdraws or supersedes one packet |
| `key` | keeper; except a member retiring their own device, or a device rotating its own key | Enrollment, retirement or rotation (§6) |

### 3.3 Bodies

Normative body schemas for all core kinds (evidence bodies are in §10.1; `key` bodies are in §6):

- **`decision`** (canonical choice key is **`chosen`** — implementations MUST NOT dual-accept legacy `choice` alongside `chosen`):
  - Required (inline or withheld via `_sd`): `question` (string), `options` (object mapping letter keys e.g. `a`/`b`/`c` to strings, optional `_sd`), `chosen` (string key in `options`), `decided_at` (`gp-time-v1`).
  - Optional: `rationale` (string, typically withheld via `_sd`), `pins` (array of `{pin, render, w, h, redactions}`), `note` (string), `_sd`.
- **`pin`:** `pin` (identifier string), `render` (`"sha256:<64-hex>"` of the flat burned-in PNG), `w` (integer), `h` (integer), `redactions` (integer ≥ 0), optional `caption` (string).
- **`revoke`:** `target` (`gp1:sha256:...` packet ID), `reason` (string), optional `superseded_by` (`gp1:sha256:...`).
- **`receipt`:** `claim` (a contract `id`), `verdict` ∈ {`falsified_in_validation`, `survived_validation`, `inconclusive`}, optional `by` (array of probe packet IDs), optional `probe` (`{ "world": "closed" | "open", "findings": integer >= 0 }` in standalone `claim_status` evaluation, §7.3).
- **`intent`** is closed: `hand`, `op`, `target` (required); `expect`, `to`, `because` (optional). Four `grove:` families exist alongside Hand intents:

```json
{ "hand": "hand:directory.example.invalid", "op": "set_field",
  "target": { "entity": "device", "key": "SN-0001", "field": "location" },
  "expect": "room-101", "to": "room-204", "because": ["gp1:sha256:<receipt>"] }
{ "hand": "grove:config", "op": "rotate_epoch",
  "target": { "epoch": "ep-0002", "pack": "pack:inventory@4", "commit": "<base64url>" } }
{ "hand": "grove:config", "op": "enroll_keeper",
  "target": { "member_id": "m-dogwood", "device_id": "dogwood-laptop", "key": "ed25519:...", "roles": ["keeper"] } }
{ "hand": "grove:config", "op": "clear_quarantine",
  "target": { "key": "ed25519:..." } }
{ "hand": "grove:vault", "op": "erase", "target": { "digests": ["<disclosure digest>"] } }
```

Any other `grove:` hand or op is `E_SCHEMA`. `approval` is closed: `intent` and `outcome` ∈ {`approve`, `abort`} required; `guards`, `side_effects` optional.

## 4. Encoding, canonicalization, signing and chaining

One digest does three jobs: it is the packet's ID, the input to its signature, and the link in its device's chain. Everything is SHA-256, Ed25519 (RFC 8032) and JCS (RFC 8785). No novel cryptography.

### 4.1 `gp-json-v1`: the strict JSON profile

Every packet, genesis config, disclosure and CLI input is parsed under these rules. A receiver MUST reject, never repair.

| Rule | Reject with |
|---|---|
| Input is UTF-8 without BOM; invalid UTF-8 or a BOM is rejected | `E_JSON` |
| RFC 8259 grammar only: no comments, trailing commas, `NaN`, `Infinity`, leading zeros or raw control characters in strings | `E_JSON` (`NaN`/`Infinity`: `E_JSON_NUMBER`) |
| No duplicate member names in any object | `E_JSON_DUP` |
| Every string, including member names, is already in Unicode NFC. Signers normalize before signing; verifiers check and reject | `E_JSON_NFC` |
| No unpaired UTF-16 surrogates, raw or escaped | `E_JSON_SURROGATE` |
| Numbers must be finite IEEE-754 doubles. Any number whose value is an integer MUST satisfy \|n\| ≤ 2^53 − 1, however it is spelled (`9007199254740992`, `1e16` and `9007199254740992.0` are all rejected) | `E_JSON_NUMBER` |
| Integral values are integers: `1.0` and `1` are the same value; `-0` is `0` | — |

Protocol integers (`seq`, `ring`, `effective_at`, `keeper_quorum`) MUST be integral and non-negative. Fractional quantities in bodies SHOULD be decimal strings (§10.2).

### 4.2 Canonical form

`JCS(v)` is RFC 8785: members sorted by UTF-16 code units (so U+1F600 sorts **before** U+FB01), numbers in ECMAScript shortest form (`1e-7`, `0.0000015`, `1`), and strings escaped exactly as ECMAScript `JSON.stringify` does: only `"`, `\`, and code points below U+0020. U+007F, U+0085, U+2028 and U+2029 stay raw in JCS bytes. Output is UTF-8.

### 4.3 base64url

All binary values use RFC 4648 §5 base64url **without padding**, and only the canonical encoding is accepted: alphabet `A–Z a–z 0–9 - _` only; no `=`, `+`, `/` or whitespace; length mod 4 ≠ 1; and decoding then re-encoding MUST reproduce the input exactly, which rejects non-zero trailing bits. Decoders that skip invalid characters are non-conforming. Failure: `E_B64` (or the field's code, such as `E_KEY_ENCODING`, `E_SIG_ENCODING`).

A canonical base64url value can begin with `-` (about 1 in 64 random keys). Tools MUST NOT treat such values as options (§9.3).

### 4.4 `gp-time-v1`

`YYYY-MM-DDTHH:MM:SSZ` exactly: ASCII digits only, uppercase `T` and `Z`, no fractional seconds, no offsets (`+00:00` is rejected), year 0001–9999, real calendar dates, hours 00–23, minutes and seconds 00–59. Leap seconds (`:60`) are rejected. Failure: `E_TIME`.

### 4.5 Digest and ID

```text
D  = SHA-256( JCS( p without members "id" and "sig" ) )
id = "gp1:sha256:" || lowercase-hex(D)
```

A recomputed D that does not match `id` is `E_ID`.

### 4.6 Signature

```text
msg = ASCII("grove-packet.v1/sig\n") || D          ; D as 32 raw bytes
sig = Ed25519.Sign(device_secret_key, msg)          ; RFC 8032 pure Ed25519
```

Because `sig` is outside the digest, nothing signs `sig.alg`. Therefore `sig.alg` MUST be the exact string `Ed25519` (not `ed25519`, `EdDSA` or `Ed448`), and any other value is `E_SIG_ALG`. There is no algorithm agility in v1.

### 4.7 Ed25519 acceptance policy

Implementations MUST accept and reject exactly the same signatures. A verifier MUST apply, in order:

1. Public key is 32 bytes (`E_KEY_ENCODING`); its y coordinate is `< p`, it decodes to a curve point, and it is not the non-canonical "x = 0 with sign bit set" form (`E_KEY_INVALID`).
2. The key is not of small order: `[8]A` is not the identity (`E_KEY_SMALL_ORDER`). This rejects all eight torsion points, including the identity key for which `R = identity, S = 0` "verifies" every message.
3. The signature is 64 bytes (`E_SIG_ENCODING`) and its scalar `S < L` (`E_SIG_MALLEABLE`).
4. Cofactorless check: encode `[S]B − [k]A` and compare it byte-for-byte to `R`, where `k = SHA-512(R ‖ A ‖ msg) mod L` (`E_SIG`).

Platform Ed25519 verifiers differ on steps 1–3 (the delta pack includes an identity-key forgery that a stock platform verifier accepts). Implementations that delegate step 4 to a platform library MUST run steps 1–3 themselves first.

### 4.8 Verification order

Intake runs these checks in order. The first failure rejects the packet with its code, and a rejected packet changes no state.

| Step | Check | Codes |
|---|---|---|
| 1 | Strict parse (§4.1), size | `E_JSON*`, `E_SIZE` |
| 2 | `issuer.role` absent; closed schema; kind body schema; `_sd` shape; `issued_at` | `E_ROLE_UNENROLLED`, `E_SCHEMA`, `E_TIME` |
| 3 | Kind accepted by this Grove | `E_KIND` |
| 4 | `sig.alg`, then `id` | `E_SIG_ALG`, `E_ID` |
| 5 | Ed25519 policy (§4.7) | `E_KEY_*`, `E_SIG_*`, `E_SIG` |
| 5b | Identical resend check (before enrollment so quarantined/retired keys still receive prior acks): exact byte match returns `E_CHAIN` with original ack `{log_index, packet}`; same `id` with different valid signature bytes returns `E_CHAIN` with no ack | `E_CHAIN` |
| 6 | Key enrolled, active, and not quarantined at this log index; enrolled role permits this kind | `E_ROLE_UNENROLLED`, `E_KEY_REVOKED`, `E_KEY_QUARANTINED`, `E_QUARANTINE_SURVIVES_ROTATE`, `E_REF` |
| 7 | `audience.grove` and `ring`, then `audience.epoch` | `E_AUDIENCE`, `E_EPOCH_MISMATCH` |
| 8 | Chain continuity (`seq >= exp_seq` and `prev == exp_prev`, or accepted-`seq` fork detection, §4.9) | `E_CHAIN` (or `quarantine` outcome) |
| 9 | Disclosures match `_sd` digests, none repeated | `E_DISCLOSURE` |
| 10 | Kind rules: SoD, Keeper rules, erasure, epochs (skipped on fork evidence, which appends `"intake": {"fork": ...}` and quarantines the key) | `E_SOD_*`, `E_KEEPER_QUORUM`, `E_ERASE_TARGET`, `E_ERASABLE_INLINE`, `E_KEY_*`, ... |

### 4.9 Export chains and fork quarantine (Q8)

Each **device key** has exactly one export chain per Grove, holding only packets that passed that device's Export Gate. The Garden's private journal is a separate local-only chain; the two are never linked, so gaps in `seq` cannot reveal private activity. A member's devices have independent chains (§6.2).

**A `seq` is consumed by signing.** A device MUST persist its next `seq` counter before releasing a signature and MUST NEVER sign two different packets with the same `(key, seq)`. If a packet is rejected by Intake (for example at step 6 or step 10), the Garden burns that `seq` and signs its replacement at a strictly higher `seq` with `prev` still pointing to the last **accepted** packet `id` (or `null` if none has been accepted yet). Because `seq` is never reused after rejection, replaying an earlier rejected packet returns `E_CHAIN` rather than quarantining an honest device, and offline fork proofs (`verify_fork_proof`) remain self-certifying without trusting Intake state.

| Event | Intake behavior |
|---|---|
| `seq < exp_seq` (not an accepted-`seq` fork) or `prev != exp_prev` | Reject `E_CHAIN`. If `prev` is unknown (missing predecessor), a gap MAY be held up to 24 hours; if `prev == exp_prev` and `seq > exp_seq`, Intake accepts immediately (earlier `seq` values were burned on rejection) |
| Fork: same key and an already-accepted `seq`, different `id`, passing steps 1–9 | Append the conflicting packet as evidence with `"intake": {"fork": {"key", "seq", "with"}}`, do NOT advance the chain or run step 10, and quarantine the key plus every pending self-rotation successor (`state.quarantine`) |
| Quarantined key activity (Q8) | Packets from any covered key fail with `E_KEY_QUARANTINED`; self-rotation or Keeper rotation fails with `E_QUARANTINE_SURVIVES_ROTATE`; single-Keeper or member-device `retire` fails with `E_SOD_KEEPER_QUORUM` |
| Quarantine clearance (Q8) | Cleared ONLY by a `grove:config` `clear_quarantine` `{key}` intent approved under R3 (`keeper_quorum` distinct Keeper members, none the proposer). Completion permanently retires every covered key at `k+1` with `reason: "forked"` (subject to K3), after which packets fail with `E_KEY_REVOKED` and a Keeper may enroll a fresh device key |
| Identical resend of an accepted packet (step 5b) | Append nothing; return `E_CHAIN` with the original `{log_index, packet}` ack (even if the key is later quarantined or retired) |
| Rejected packet | Consumes `seq` on the signing device; changes no Grove state. The Garden signs any replacement at a higher `seq` with `prev` = last accepted `id` |

Fork proofs `{key, seq, packets: [p1, p2]}` are self-certifying offline (`verify_fork_proof`), and replicas seeing a fork pair in either order converge on identical `state.quarantine` records.

### 4.10 Log, acks, Merkle log and checkpoints

On acceptance the Grove appends a log entry and returns an ack (`{log_index, packet}` in Intake/replay; signed `grove-ack.v1` transport wrapping is reserved for Ring 1+ deployment profiles). Gardens keep every ack.

```text
entry_i = { "log_index": i, "packet": id_i, "intake": annotations_i }   ; annotations: §8, §4.9
head_-1 = SHA-256( JCS(genesis config) )                               ; raw bytes, = Grove ID digest
head_i  = SHA-256( ASCII("grove-packet.v1/log\n") || head_(i-1) || SHA-256( JCS(entry_i) ) )
```

- **Ring 1 checkpoints:** `{log_size, head, state_hash, time}` (operating-key enrollment is reserved and not yet vectored in Draft 0.2).
- **Ring 2 Merkle log & Keeper co-signed checkpoints (RFC 9162):** Leaf *i* is `JCS(entry_i)`, hashed with RFC 9162 domain separation (`0x00 || leaf`, `0x01 || left || right`). Consistency proofs with `m = n` require an empty proof and equal roots; with `m = 0` an empty proof and the empty-tree root. Inclusion proofs do not bind `tree_size` on their own; verifiers take `log_size` from a verified checkpoint. A Ring 2 checkpoint envelope is:
  ```json
  { "checkpoint": { "v": "gp-checkpoint-v1", "grove": "grove:sha256:...", "ring": 2,
                    "log_size": 7, "head": "<hex>", "root": "<hex>", "state_hash": "<hex>",
                    "time": "2026-12-12T16:47:00Z" },
    "sigs": [ { "key": "ed25519:...", "value": "<base64url>" } ] }
  ```
  Each signature signs `ASCII("grove-packet.v1/checkpoint\n") || SHA-256(JCS(checkpoint))` under a Keeper device key that is active and not quarantined at `log_size`, with at least `keeper_quorum` distinct Keeper members (K1). Errors: `E_AUDIENCE` (non-Ring-2), `E_CHECKPOINT_SIG` (invalid/duplicate/non-Keeper/retired/quarantined signer), `E_CHECKPOINT_QUORUM` (fewer than `keeper_quorum` distinct Keeper members), `E_CHECKPOINT_MISMATCH` (`head`, `root`, or `state_hash` disagrees with the log), `E_MERKLE_INDEX`, `E_MERKLE_PROOF`, `E_MERKLE_ENCODING`. Two validly co-signed checkpoints at the same `log_size` with different roots prove a signed split view.

## 5. Selective redaction

Unchanged in substance from Draft 0.1. Redaction uses salted-hash commitments (the SD-JWT approach, RFC 9901) over a JCS body.

```text
salt       = 16 random bytes from a CSPRNG, never reused
disclosure = base64url( JCS( [ base64url(salt), member_name, member_value ] ) )
digest     = base64url( SHA-256( ASCII(disclosure) ) )
```

The withheld member is removed and its digest added to that object's `_sd` array. `_sd` MUST be non-empty, sorted, duplicate-free, a multiple of 4 long (padded with decoy digests), and each entry MUST decode to 32 bytes (`E_SCHEMA`). A disclosure MUST be canonical (its decoded bytes equal the JCS of its own array) and its salt 16 bytes (`E_DISCLOSURE`). Rules carried from Draft 0.1: no unsalted hash of private content ever crosses the Gate; salts leave only inside chosen disclosures; inline disclosure is permanent; a contract cannot withhold its `predicate`; redaction is fixed at signing; burned-in pin regions are re-encoded from a destroyed raster and checked by the `pins-burned-in` guard. Transport bundles are `{gp_bundle, packet, disclosures, blobs}`; the packet is identical for every recipient and only the disclosure set differs.

## 6. Membership, devices and Keeper-bound roles

**Roles are not self-asserted.** A packet proves only which device key signed it. The device's member, device name and roles are looked up in the enrollment registry at the packet's log index. Nothing in a packet can add authority.

### 6.1 Genesis

A Grove begins with a signed genesis config. Its digest is the Grove ID.

```json
{ "config": {
    "gp_genesis": "grove-packet.v1", "name": "Example Grove (example.invalid)", "ring": 1,
    "created_at": "2026-12-12T15:00:00Z",
    "kinds": ["approval", "decision", "evidence", "intent", "key", "receipt", "revoke"],
    "members": [
      { "member_id": "m-ash",   "device_id": "ash-laptop",   "key": "ed25519:...", "roles": ["keeper"] },
      { "member_id": "m-birch", "device_id": "birch-laptop", "key": "ed25519:...", "roles": ["keeper"] },
      { "member_id": "m-cedar", "device_id": "cedar-laptop", "key": "ed25519:...", "roles": ["keeper"] } ],
    "keeper_quorum": 2,
    "epoch": { "id": "ep-0001", "pack": "pack:inventory@3", "commit": "<base64url>" },
    "erasable": ["device.owner"] },
  "sigs": [ { "key": "ed25519:...", "value": "<base64url>" } ] }
```

```text
G        = SHA-256( JCS(config) )
grove id = "grove:sha256:" || lowercase-hex(G)
each sig = Ed25519.Sign( genesis_keeper_key, ASCII("grove-packet.v1/genesis\n") || G )
```

Members with `keeper` in `roles` are the **Genesis Keepers**. Validity:

- `members` entries are closed; roles are a non-empty, sorted, duplicate-free subset of {`approver`, `keeper`, `steward`, `verifier`}; keys pass §4.7 steps 1–2; no key or `device_id` repeats (`E_KEY_DUPLICATE`).
- **K1 (Quorum & Liveness):** `keeper_quorum` ≥ 2 and **strictly `<`** the number of **distinct `member_id`s** among Genesis Keepers (`E_GENESIS_QUORUM`, so a quorum-2 Grove requires at least 3 distinct Keeper members and a single quarantined Keeper cannot deadlock governance). Two keeper devices of one member count once.
- Every signature is by a listed Genesis Keeper key, used once, and valid (`E_GENESIS_SIG`); signatures from at least `keeper_quorum` distinct Keeper `member_id`s are present (`E_GENESIS_QUORUM`).
- In Intake mode the Vault holds the genesis epoch's match key and it matches `epoch.commit` (`E_EPOCH_KEY_MISMATCH`, §8.3).

Genesis members are active from log index 0.

### 6.2 One key per device

Each device generates its own key for each Grove it joins (native Gardens SHOULD store keys as non-extractable in the OS keystore; standalone single-file browser Gardens MUST document IndexedDB seed/backup exposure clearly). Private keys MUST NOT be copied between devices. Each device key has its own export chain. A `device_id` is bound to one `member_id` forever and to at most one active key at a time (`E_KEY_DUPLICATE`). Keys never repeat across bindings (`E_KEY_DUPLICATE`). The same person in two Groves has unrelated keys and member IDs.

### 6.3 Enrollment

```json
{ "op": "enroll", "member_id": "m-alder", "device_id": "alder-laptop",
  "key": "ed25519:...", "roles": ["steward"], "effective_at": 3 }
```

A `key` packet with `op: "enroll"` MUST be signed by a device enrolled with `keeper` (`E_ROLE_UNENROLLED`). `effective_at` is a log index ≥ the packet's own index. Roles MUST NOT include `keeper` (`E_SOD_KEEPER_QUORUM`); Keeper grants use §6.6.

At intake, a packet is checked against the binding of its `issuer.key`:

- no binding, or `log_index < effective_at` → `E_ROLE_UNENROLLED`;
- binding ended at or before this index → `E_KEY_REVOKED`;
- binding lacks a role that may issue this kind (§3.2) → `E_ROLE_UNENROLLED`;
- `issuer.role` present at all → `E_ROLE_UNENROLLED`, checked before the signature, so a role claim is never evidence of anything.

### 6.4 Retirement and compromise

```json
{ "op": "retire", "key": "ed25519:...", "reason": "key_compromise", "effective_at": 4 }
```

Signed by any Keeper, or by any active device of the **same member** (a member may always reduce their own authority). The target must have a live binding (`E_REF`).

| `reason` | `effective_at` | Effect |
|---|---|---|
| `retired` | ≥ this packet's index | Key rejected (`E_KEY_REVOKED`) from `effective_at` onward |
| `key_compromise` | between the key's enrollment index and this packet's index | Key rejected from the next index onward. Packets it signed in `[effective_at, this index)` stay in the log, still verify, and are listed in state as **tainted** so the Reconciler surfaces them for Keeper review |

Only the named device is affected. The member's other devices, and every packet before `effective_at`, keep verifying. Retiring a quarantined key directly is rejected (`E_SOD_KEEPER_QUORUM`; clearance uses `clear_quarantine` under R3, §4.9). **K3:** a retirement or clearance that would leave fewer than `keeper_quorum` distinct `member_id`s with a live, **non-quarantined** Keeper binding is rejected (`E_KEEPER_QUORUM`).

### 6.5 Rotation

`{ "op": "rotate", "key": <old>, "new_key": <new>, "effective_at": n }`, signed by the old key itself or by a Keeper. The new key inherits member, device and roles from `effective_at`; the old key ends there. The new key starts a new export chain at `seq` 0.

### 6.6 Keeper grants

**K2:** a Keeper is added only by a `grove:config` intent with op `enroll_keeper` that reaches `keeper_quorum` approvals under R3. The binding is active from the index after the approval that completes the quorum.

## 7. Grove-side processing

### 7.1 Determinism contract

```text
state      = Reconcile( log[0..n], config_at(n) )
state_hash = lowercase-hex( SHA-256( JCS(state) ) )
```

Every input comes from the log. Order is `log_index`. No wall clock, randomness, network or model call happens inside `Reconcile`. Config changes are approved intents, so `config_at(n)` is replayable. The state object, `gp-state-v1`, has these members:

```text
v           "gp-state-v1"
grove       "grove:sha256:<64-hex>"
log_size    integer >= 0
head        lowercase hex of head_(log_size - 1)
epoch       active epoch id string
epochs      { id: {commit, from, until} }
registry    { key: {member_id, device_id, roles, from, until, reason, compromised_from} }
            ; reason in {null, "retired", "key_compromise", "rotated", "forked"}
intents     { id: {hand, op, target, proposer, approved_by[], status, executed_at} }
            ; status in {"open", "approved"}; approved_by sorted member_ids; executed_at set at completion index
erasable    { digest: {packet, path, epoch, tag, status, erased_at} }
tainted     [ packet ids, sorted ]
quarantine  { forked_key: {member_id, device_id, seq, packets[2], keys[], from, cleared_at, cleared_by} }
            ; omitted when empty (present only once at least one fork has occurred)
entities, discrepancies, claims      ; Reconciler projection tables ({} in Intake-only replay)
```

`proposer` and `approved_by` hold `member_id`s. Absent values are `null`, never omitted (except `quarantine`, which is omitted when no fork has occurred so v1.1 `state_hash` values remain unchanged).

### 7.2 Per-field source authority

A pack ranks sources per field with an optional `max_age`. A field's current value is the latest observation from the highest-ranked source that has a value (or the latest observation if the field is unranked); a disagreeing lower-ranked source raises a discrepancy; a stale authority falls through and raises `stale-authority`. Erasable fields are compared through match tags only (§8). No discrepancy is resolved by writing to a Hand automatically.

### 7.3 Claim status

Chronological receipts (`{verdict, probe?}`) and live Field evidence determine claim status:

- No receipts → `untested`; `falsified_in_validation` → `falsified` (records prior falsification); `inconclusive` → keeps status, sets `flagged: true`.
- `survived_validation` moves a claim to `holding` ONLY when: (a) if `probe` is absent, there was no prior falsification (otherwise keeps status, `flagged: true`); (b) `probe.findings <= max_findings` (if `probe.findings > max_findings`, the claim MUST NOT move to `holding` — keeps status, `flagged: true`); and (c) **T1:** an open-world probe with `0` findings (`not_detected`) cannot prove absence, so it keeps status and sets `flagged: true`.
- **T2:** If live Field evidence makes the contract's own predicate fail (`count > max_findings`), the claim is `falsified` regardless of receipts, flags, or `max_findings`. The `no-open-falsification-in-because` guard blocks intents resting on a falsified claim.

### 7.4 Separation of duties

All rules compare the canonical `member_id` from enrollment. Device keys, device names and role claims are never compared.

| Rule | Statement | Code |
|---|---|---|
| R1 | The member approving an intent is not the member who proposed it, from any device | `E_SOD_SELF_APPROVE` |
| R2 | The member issuing a `receipt` is not the member who issued the contract, from any device | `E_SOD_SELF_RECEIPT` |
| R3 | Intents on `grove:config` or `grove:vault` need approvals from `keeper_quorum` distinct Keeper members, none of them the proposer. A second approval by the same member, from any device, is rejected | `E_SOD_SELF_APPROVE`, `E_SOD_DUPLICATE_MEMBER` |
| R4 | At Ring ≥ 1, a Hand intent is accepted only if at least 2 distinct members currently hold `approver` | `E_SOD_APPROVER_POOL` |
| K1 | Genesis quorum ≥ 2 and strictly `<` distinct Genesis Keeper members (§6.1) | `E_GENESIS_QUORUM` |
| K2 | Keeper grants only via R3 (§6.6) | `E_SOD_KEEPER_QUORUM` |
| K3 | Live non-quarantined Keeper members never fall below quorum (§6.4) | `E_KEEPER_QUORUM` |

Worked case (vector 12.3): Laptop A of `m-alder` (steward) proposes; Desktop B of `m-alder` (approver) approves → `E_SOD_SELF_APPROVE`; `m-hazel` approves → accepted. An approval on an intent that is no longer open is `E_INTENT_CLOSED`. A Hand intent needs one approval; `abort` outcomes are recorded and never count.

### 7.5 Writes to the Hands

Unchanged: at Ring 2+, an approved intent runs a compare-and-set through the Hand adapter, which reads back and emits `field` evidence; the intent is done only when the read-back matches `to`. Ring 1 has no writes.

## 8. Erasure, match tags and epochs

Erasure wins over keeping every value forever, and replay determinism (G4) still holds, because the Reconciler never depends on an erasable value's plaintext.

### 8.1 Erasable fields

A pack lists erasable fields as `entity.field` (genesis `erasable`). For a `field` evidence packet on such a field, the `value` member MUST be withheld (`E_ERASABLE_INLINE`) and its disclosure MUST accompany the packet to Intake (`E_DISCLOSURE`). Intake then:

- **(a) Vault AEAD (`gp-vault-v1`):** Encrypts the disclosure under a fresh per-disclosure 32-byte data key (`AEAD_AES_256_GCM`, RFC 5116, unique 96-bit CSPRNG nonce, 128-bit tag), storing the data key only in the Vault and the ciphertext record `{v: "gp-vault-v1", alg: "AEAD_AES_256_GCM", digest, grove, epoch, packet, pointer, nonce, ct, tag}` beside the log with 5-field AAD:
  ```text
  AAD = ASCII("grove-packet.v1/vault\n") || JCS({digest, epoch, grove, packet, pointer})
  ```
  Data keys and nonces MUST never repeat (`E_VAULT_KEY_REUSE`, `E_VAULT_NONCE_REUSE`); invalid lengths/shapes/tags/auth/plaintext-digest checks fail closed with `E_VAULT_KEY`, `E_VAULT_NONCE`, `E_VAULT_TAG`, `E_VAULT_RECORD`, `E_VAULT_AUTH`, `E_VAULT_DIGEST`, and opening a shredded record fails with `E_VAULT_SHREDDED`.
- **(b) Match tag annotation:** Records the value's match tag as an intake annotation in the log entry:

```json
"intake": { "tags": [ { "digest": "<disclosure digest>", "path": "/body/value", "tag": "<base64url>" } ] }
```

### 8.2 Match tags

```text
tag = base64url( HMAC-SHA-256( epoch_match_key, UTF-8(pointer) || 0x00 || JCS(value) ) )
```

`pointer` is the RFC 6901 JSON Pointer of the withheld member within the packet (for example `/body/value`). It MUST be `""` or start with `/`, use only `~0` and `~1` escapes, be NFC, and contain no U+0000 (`E_MATCH_PATH`). JCS never emits a raw 0x00 byte, so the NUL is an unambiguous separator. Draft 0.1's unframed form collides: `("/body/a1", 2)` and `("/body/a", 12)` both concatenate to `/body/a12`. Match keys are exactly 32 bytes.

The Reconciler sees erasable values only as tags: it can test equality, group and detect duplicates, but cannot sort, compare ranges or compute on them. Display values are joined in after reconciliation, outside `state_hash`.

### 8.3 Epochs and match-key rotation

An epoch binds one match key to one pack version. Match keys:

- are 32 random bytes held **only in the Vault**, never in packets, log entries, checkpoints or log backups;
- are committed in the log as `commit = base64url( SHA-256( ASCII("grove-packet.v1/epoch\n") || UTF-8(epoch_id) || 0x00 || key ) )`;
- rotate per pack version through a `grove:config` `rotate_epoch` intent under R3. An intent `target` containing `match_key` is rejected (`E_KEY_MATERIAL_IN_LOG`).

When the approval completing R3 is accepted at index *k*, Intake checks the Vault's new key against `commit` (`E_EPOCH_KEY_MISMATCH`), re-tags every **live** erasable value under the new key, records them as `"intake": {"retag": [...]}` on entry *k*, and then **destroys the previous epoch's match key**. The new epoch is active from *k*+1. Every packet MUST carry the active epoch in `audience.epoch` (`E_EPOCH_MISMATCH`), so a packet cannot be replayed into another epoch.

Effect: equality joins keep working across epochs through re-tags; erased values are never re-tagged; and once the old key is destroyed, old tags in backups can no longer be brute-forced. Old checkpoints stay verifiable because replay uses the recorded tags, not the keys.

### 8.4 Crypto-shredding

Erasure is a `grove:vault` `erase` intent naming disclosure digests of live erasable values (`E_ERASE_TARGET` otherwise), approved under R3. When the quorum completes at index *k*, the Vault destroys each named data key, and state marks the value `erased` with `tag: null` and `erased_at: k`. The packet, its digests, its log entry and its original tag annotation remain; signatures still verify; and a replay with **no Vault at all** reproduces every checkpoint and the final `state_hash` exactly. The UI shows `[erased]`. Crypto-shredding erases the Grove's copy only; it cannot reach copies made elsewhere or the issuer's own Garden.

### 8.5 Replay mode

An auditor replays the log with annotations as recorded and without the Vault. Recorded annotations MUST be structurally consistent with the packets (each erasable `field` packet has exactly one tag for a digest in its `_sd`; each completed rotation re-tags exactly the live set), else `E_INTAKE_RECORD`.

## 9. Models, rendering and tooling portability

### 9.1 Compute modes and provenance

The Garden's compute adapter speaks one de-facto chat-completions HTTP interface. Modes: `none` (nowhere), `local` (loopback server; physical guarantee if it has no outbound network) and `zdr_cloud` (a routing provider with zero data retention requested on **every** request; a policy claim, not a proof; provider tools and plugins MUST be disabled). Provider eligibility lists change, so work a person marks sensitive defaults to `local` or `none`. `provenance.ai_assist` records `mode`, the reported model name and `role` (`draft`, `summary`, `redaction_suggestion`, `none`). It is for audit, not trust; prompts are never stored in packets. The Grove never calls a model inside `Reconcile`; optional Grove-side summaries are off by default and never become packets.

### 9.2 `gp-render-v1`

When a model or a human console reads packets, they are rendered byte-exactly:

```text
<<<gp-render-v1 id=<esc(id)> kind=<esc(kind)>
<esc(pointer)> = <value>          ; one line per leaf of the packet minus id and sig
>>>
```

Leaves are visited depth-first with members in JCS order and array elements in order. Strings render as `"` + esc(s) + `"`; numbers, booleans and `null` as their JCS form; empty objects and arrays as `{}` and `[]`. Each `_sd` array renders once as `<pointer>/_sd = [withheld]`, with no count, because decoys make counts meaningless. `esc` applies JCS escaping and additionally writes these code points as a backslash, `u` and 4 lowercase hex digits: U+007F–U+009F (C1 controls, including NEL U+0085), U+2028, U+2029, U+202A–U+202E and U+2066–U+2069 (bidi controls). Output is UTF-8 with LF line endings and a final LF. No raw line separator, bidi override or control character can therefore reach a model or a terminal, and a value cannot forge a fence line. The surrounding prompt states that rendered blocks are data. A model answer that cites evidence MUST cite packet IDs, which the Garden checks mechanically.

### 9.3 CLI portability rules

Reference and third-party tools that handle grove packets MUST:

1. Accept every option as `--flag=value`. Base64url keys, seeds and tags may begin with `-` (for example `--key=-BM30…`); the two-token form `--flag -BM30…` is ambiguous to common argument parsers and MUST NOT be relied on by scripts.
2. Read stdin and files as raw bytes and decode them as strict UTF-8 under §4.1.
3. Write output as raw UTF-8 bytes with LF line endings, bypassing platform text modes, code pages and newline translation, so Windows, macOS and Linux produce byte-identical output.
4. Exit 0 on success, 1 on a protocol rejection (with the reason code alone on stdout), 2 on a usage error.

## 10. Evidence tiers and predicates

### 10.1 Evidence tiers (Q1 resolved)

| Tier | Definition | Body (required members) | Issued by |
|---|---|---|---|
| **Contract** | A checkable declarative expectation | `tier: "contract"`, `claim` (text), `predicate` (§10.2, never withheld), `scope` | steward |
| **Probe** | One executed deterministic check of a contract | `tier: "probe"`, `tests` (contract id), `inputs` `{log_size, state_hash}`, `result` `{findings, passed}`, `ran_at` | verifier |
| **Field** | One observed value from one source at one time | `tier: "field"`, `source`, `entity`, `key`, `field`, `value` (or withheld), `observed_at`, optional `source_version` | steward or Hand adapter device |

A probe MUST be reproducible: any verifier that replays the log to `inputs.log_size` and checks `inputs.state_hash` MUST obtain the same `findings`.

### 10.2 `gp-pred-v1` (Q2 resolved)

There is no expression parser in v1. A predicate selects one detector from a closed catalog and supplies closed, typed parameters:

```json
{ "lang": "gp-pred-v1", "detector": "missing_record",
  "params": { "entity": "device", "field": "owner", "where": { "status": "active" } },
  "max_findings": 0 }
```

The contract holds when the detector's finding count is ≤ `max_findings` (default 0). `where` is always a conjunction of exact-equality tests `{field: value}` and MUST NOT test erasable fields (`E_PRED`); there are no operators, regular expressions, loops, recursion or user functions. Every detector runs in O(n log n) over the Reconciler's tables, so predicates are total, non-Turing-complete, ReDoS-free and have no evaluation attack surface. Decimal quantities are decimal strings (`-?[0-9]+(\.[0-9]{1,18})?`) evaluated in exact scaled-integer arithmetic, never floating point (a JSON float parameter like `0.5` is `E_PRED`; non-decimal values are skipped by `aggregate_variance` and caught by `data_quality`). Unknown detectors or parameters, `missing_record` on an open-world set, `claim_check` on an unknown contract, `field_authority_drift` on an unranked field, or detectors other than `value_mismatch`, `duplicate_serial`, `missing_record`, `status_conflict` and `field_authority_drift` applied to an erasable field, are rejected (`E_PRED`). Findings sort deterministically by the bytes of their `JCS` form, and every evaluation returns `{count, findings, passed, assurance}` where `assurance` ∈ {`detected`, `absent` (closed world), `not_detected` (open world)}.

| Detector | Parameters | Finding shape / semantics |
|---|---|---|
| `value_mismatch` | `entity`, `field`, `sources[2]`, `where?` | `{key, a, b}` — entity whose latest values from the two sources differ (JCS or tag equality) |
| `ledger_gap` | `entity`, `field` (integer), `partition?`, `where?` | `{partition, from, to}` — missing integer range between min and max of `field` within a partition (`count` is total missing integers) |
| `status_conflict` | `entity`, `field`, `source_a`, `source_b`, `conflicts[[a,b]…]` | `{key, a, b}` — entity whose `(source_a, source_b)` pair is listed as conflicting |
| `duplicate_serial` | `entity`, `field`, `where?` | `{value, keys[]}` — value shared by more than one entity key |
| `data_quality` | `entity`, `field`, `rule` ∈ {`required`, `type`, `enum`, `length_range`, `int_range`, `decimal_range`, `format`}, `arg` (omitted for `required`; `{min, max}` for ranges; `type` ∈ {`string`, `int`, `bool`, `decimal`}; `format` ∈ {`gp-time-v1`, `base64url`, `nfc`, `ascii-printable`}) | `{key, rule, value}` — entity failing the rule |
| `missing_record` | `entity`, `field`, `where?` | `{key}` — entity in a **closed-world** entity set (`closed_world: true`) lacking an authoritative value for `field` (`E_PRED` on open-world) |
| `aggregate_variance` | `entity`, `field` (decimal), `group_by?`, `source_a`, `source_b` or `expected`, `tolerance` (decimal string) | `{group, a, b, diff}` — group whose sums differ by more than `tolerance` |
| `temporal_order` | `entity`, `before`, `after` (both `gp-time-v1` fields) | `{key, before, after}` — entity where `after` < `before` |
| `claim_check` | `claim` (contract id), `expect` ∈ {`holding`, `untested`, `falsified`} | `{claim, actual, expect}` — referenced claim whose status differs (no recursion; `E_PRED` on unknown contract) |
| `field_authority_drift` | `entity`, `field`, `where?` | `{key, expected_source, actual_source}` — entity whose current value did not come from the top-ranked source (`E_PRED` on unranked field) |

## 11. Error codes

Codes are stable ASCII identifiers. Signed rejection reasons, CLI output and test vectors use exactly these strings.

| Code | Meaning |
|---|---|
| `E_JSON`, `E_JSON_DUP`, `E_JSON_NFC`, `E_JSON_SURROGATE`, `E_JSON_NUMBER` | §4.1 violations |
| `E_B64`, `E_TIME`, `E_SIZE`, `E_SCHEMA`, `E_KIND` | Encoding, time, size, shape, unaccepted kind |
| `E_SIG_ALG`, `E_ID` | `sig.alg` not exactly `Ed25519`; `id` mismatch |
| `E_KEY_ENCODING`, `E_KEY_INVALID`, `E_KEY_SMALL_ORDER` | Key bytes, canonicality, small order |
| `E_SIG_ENCODING`, `E_SIG_MALLEABLE`, `E_SIG` | Signature bytes, `S ≥ L`, failed equation |
| `E_ROLE_UNENROLLED`, `E_KEY_REVOKED`, `E_KEY_DUPLICATE`, `E_KEY_QUARANTINED`, `E_QUARANTINE_SURVIVES_ROTATE`, `E_REF` | Enrollment, quarantine (§4.9 Q8), and references |
| `E_AUDIENCE`, `E_EPOCH_MISMATCH`, `E_CHAIN`, `E_DISCLOSURE` | Addressing, epoch, chain, disclosures |
| `E_SOD_SELF_APPROVE`, `E_SOD_SELF_RECEIPT`, `E_SOD_DUPLICATE_MEMBER`, `E_SOD_APPROVER_POOL`, `E_SOD_KEEPER_QUORUM` | R1–R4, K2 |
| `E_GENESIS_QUORUM`, `E_GENESIS_SIG`, `E_KEEPER_QUORUM` | K1, genesis signatures, K3 |
| `E_INTENT_CLOSED`, `E_ERASE_TARGET`, `E_ERASABLE_INLINE` | Intent lifecycle, erasure |
| `E_MATCH_PATH`, `E_KEY_MATERIAL_IN_LOG`, `E_EPOCH_KEY_MISMATCH`, `E_INTAKE_RECORD` | Match tags, Vault separation, replay records |
| `E_VAULT_KEY`, `E_VAULT_NONCE`, `E_VAULT_TAG`, `E_VAULT_AUTH`, `E_VAULT_DIGEST`, `E_VAULT_RECORD`, `E_VAULT_SHREDDED`, `E_VAULT_NONCE_REUSE`, `E_VAULT_KEY_REUSE` | Vault `AEAD_AES_256_GCM` (§8.1, §8.4) |
| `E_MERKLE_INDEX`, `E_MERKLE_PROOF`, `E_MERKLE_ENCODING` | RFC 9162 Merkle log proofs (§4.10) |
| `E_CHECKPOINT_SIG`, `E_CHECKPOINT_QUORUM`, `E_CHECKPOINT_MISMATCH` | Ring 2 Keeper co-signed checkpoints (§4.10) |
| `E_PRED` | Predicate outside the `gp-pred-v1` catalog |
| `E_KEY_MISMATCH` | CLI only: `--pub` differs from `issuer.key` |

## 12. Why this could fail in the open-source world

The most likely outcome is a quiet death: a well-specified protocol with one implementation and no second user. Draft 0.1's analysis stands; the mitigations below are design rules.

| Failure mode | Design against it |
|---|---|
| Protocol before product | Ring 0 must be useful alone; v1 freezes only after 2 independent implementations pass the vectors |
| Consent theater | Gates only at boundary crossings; expiring standing consent; the Garden warns when approvals look reflexive |
| Key loss | Per-device keys mean losing one device no longer locks a member out; forced encrypted key backup; rotation |
| Maintainer burnout | Authors never merge their own changes; spec changes need 2 maintainers; the suite, not a repo, defines correctness; stay under 25 pages |
| Capture and sprawl | CC0 spec, Apache-2.0 code, no certification trademark; 8 closed core kinds; promotion needs 2 users plus vectors |
| Adapter rot | Adapters outside core, declarative, read-only by default, self-probing |
| Predicate creep | The detector catalog is closed; a new detector is a minor release with vectors, never a plug-in |
| Platform drift | Every encoding and CLI rule has byte-exact vectors in two runtimes |
| Clean-room contamination | DCO sign-off, synthetic fixtures (`example.invalid`), a lint that blocks real-looking identifiers |

Kill criteria are unchanged: stop before building the Grove if the author does not use the Ring 0 Garden weekly for 12 weeks; demote the protocol to an internal format if no second implementation appears within 12 months of a public v1 draft; fix the workflow before adding features if a Ring 1 pilot's flagship report is not preferred by week 8.

## 13. Versioning, conformance and open questions

### 13.1 Versioning

No algorithm agility in v1: Ed25519 and SHA-256 only. Minor releases (v1.x) may add core kinds, detectors and optional body members with vectors; they never change digest, signature, chain or tag rules. A breaking change is v2 with a new `gp` value and new signature prefix. Hybrid post-quantum signatures are a v2 topic.

### 13.2 Conformance

The suite, not the prose, is the final authority.

| Area | Covers | Vectors |
|---|---|---|
| Canonicalization | JCS ordering by UTF-16, number forms, NFC, surrogates, safe integers, BOM, duplicates | base set†; **14** (`wire/json`, `cli/jcs-*`) |
| Encodings | Canonical base64url, `gp-time-v1` | **14** (`wire/b64url`, `wire/time`) |
| ID and signature | Valid, tampered, wrong prefix; `sig.alg`; malleable S; small-order, non-canonical and off-curve keys; RFC 8032 test 1 | base set†; **14** (`wire/ed25519`, `wire/packet`) |
| Redaction | Disclosure match, decoys, duplicates, withheld predicate | base set†; **13** (disclosure cases) |
| Chains & fork quarantine | Identical-resend ack, chain fork quarantine across Groves, Q8 quarantine survives self-rotation (`E_QUARANTINE_SURVIVES_ROTATE`), 2-Keeper clearance + permanent key retirement | **15** (`conformance/v1.2/`) |
| Role binding | Enrolled roles, spoofed `issuer.role`, unenrolled keys, multi-device SoD bypass, R2, R4 pool, revoked and rotated keys, compromise taint, Keeper grants, K1–K3, genesis | **12** (`conformance/v1.1/`) |
| Match tags and epochs | NUL framing and the unframed collision, pointer rules, epoch rotation and re-tag, Vault commitment, key-material-in-log, epoch binding, erasure, replay parity across 2 epochs | **13** (`conformance/v1.1/`) |
| Rendering | Byte-exact `gp-render-v1` with NEL, U+2028, bidi | **14** (`cli/render-unicode`) |
| CLI portability | `-`-prefixed keys and seeds via `--flag=value`, UTF-8 LF output, exit codes | **14** (`cli/*`) |
| Replay | A fixed log and config produce one exact `state_hash` | **12**, **13**, **15** |
| Predicates (`gp-pred-v1`) | All 10 fixed detectors, scaled-integer decimals, closed parameters, `E_PRED`, Contract/Probe/Field tiers, unsuppressible `falsified` | **16** (`conformance/v1.2/`) |
| Vault AEAD (`AES-256-GCM`) | NIST SP 800-38D known-answer vectors, per-disclosure AAD binding, tamper rejections (`E_VAULT_*`), crypto-shredding replay parity | **17** (`conformance/v1.2/`) |
| Merkle Ring 2 (RFC 9162) | Leaf/interior domain separation, roots, inclusion & consistency proofs, split-view rejection, signed checkpoints | **18** (`conformance/v1.2/`) |

† `conformance/v1.0/` is retained as the legacy Draft 0.1 archive (it precedes removal of `issuer.role`). New Draft 0.2 implementations target **`v1 Core`** first (`conformance/v1.1/vectors/14-*.json` + `examples/garden-to-forest/`), then opt into named extensions (`12`–`13` for Team Pilot, `conformance/v1.2/` `15`–`18` for Department & Audit) as needed. Rare/edge error paths (`E_SIZE`, `E_KIND`, `E_INTENT_CLOSED`, `pin`/`revoke`/`x-` kinds) are tracked for pre-freeze expansion.

**Conformance profiles (Core + named extensions).** Implementers claim conformance per profile rather than all-or-nothing:

- **`v1 Core` (Milestones 1–2):** Strict JSON/JCS, base64url, `gp-time-v1`, Ed25519 §4.7 ID and signature verification, `_sd` selective disclosure commitments, `gp-render-v1`, and CLI portability (`conformance/v1.1` vector `14` + `examples/garden-to-forest/`). Fields used by later extensions (`chain`, `audience.epoch`) are reserved in the envelope so Core stays forward-compatible without requiring Core-only verifiers to run Intake, Vault, or Merkle state machines.
- **`Team Pilot` extension (Milestone 4):** `v1 Core` plus Keeper-enrolled roles, member-level SoD, match-key epochs, and deterministic log replay (`conformance/v1.1` vectors `12`–`13`).
- **`Department & Audit` extensions (Milestones 6–7 — optional):** Fork quarantine (`15`), `gp-pred-v1` 10-detector catalog (`16`), Vault `AEAD_AES_256_GCM` (`17`), and RFC 9162 Merkle Ring 2 proofs (`18`) in `conformance/v1.2/`, held as optional extensions until real pilots confirm which threats require them.

Both the `v1.1` and `v1.2` packs run in Python 3.9+ and Node 18+ with zero third-party installs and cross-check the two byte-for-byte.

### 13.3 Freeze criteria

- **`v1 Core` freezes** when two implementations written independently from this text pass the `v1 Core` vectors (`conformance/v1.1` vector `14`, `_sd` disclosure verification, and `examples/garden-to-forest/`). Freezing Core does not require implementing the Team Pilot or Department/Audit extensions.
- **Named extensions freeze independently** when (a) two independent implementations pass that extension's vectors and invariant checks (`conformance/checks/`), and (b) at least one real pilot has validated the workflow (for `Team Pilot`, replaying its log to a matching `state_hash`).

All spec open questions (Q1–Q8) are resolved; additional negative vectors for unexercised error paths and kinds are being added prior to freeze. The included Python and Node implementations were written together; they prove cross-runtime determinism, not independence.

### 13.4 Open questions

| # | Question | Status |
|---|---|---|
| Q1 | Evidence tiers | **Resolved** (§10.1) |
| Q2 | Predicate language | **Resolved**: closed detector catalog (§10.2) |
| Q3 | Encryption to the Grove: end-to-end encryption would hide packets from the host, but `Reconcile` needs plaintext | **Resolved**: no packet E2EE in v1 (rely on TLS transport + `_sd` selective disclosure + Vault `AES-256-GCM`); E2EE deferred to v2 |
| Q4 | Erasure | **Resolved**: crypto-shredding (§8.4) |
| Q5 | Several devices for one person | **Resolved**: per-device keys and chains, member-level SoD (§6) |
| Q6 | Ring 3 trust: who decides whose receipts count in federation | **Resolved**: explicit per-Grove allow-list only in v1; federated trust graphs deferred to v2 / Ring 3 |
| Q7 | Match tags as personal data; key theft | **Resolved**: NUL framing, per-epoch keys in the Vault, destroy-after-re-tag (§8.2–8.3). Whether tags count as pseudonymous personal data is a legal question each deployment answers; the protocol minimizes their lifetime |
| Q8 | Fork quarantine: should quarantine survive a key rotation automatically? | **Resolved**: quarantine survives self-rotation; ONLY 2-Keeper approval clears quarantine, and the forked device key is permanently retired |

### 13.5 Normative references

RFC 2119 and RFC 8174 (requirement keywords) · RFC 3339 (timestamps, profiled by §4.4) · RFC 4648 (base64url) · RFC 6901 (JSON Pointer) · RFC 8032 (Ed25519) · RFC 8259 (JSON) · RFC 8785 (JCS) · RFC 2104 (HMAC) · RFC 9162 (Merkle logs) · RFC 9901 (SD-JWT disclosures) · RFC 5116 (AEAD_AES_256_GCM).
