# RFC-0002: Grove Intake Profiles (`grove-intake.v1`)

* **Status:** Draft 0.1 (Companion Extension to [`RFC-0001: grove-packet.v1`](RFC-0001-grove-packet-v1.md))
* **License:** [`CC0-1.0`](../LICENSE-SPEC) (+ patent non-assert in [`PATENTS.md`](../PATENTS.md))
* **Scope:** How a private Grove deterministically recognizes departmental exports (CSV/JSON from inventory, procurement, ticketing, or custom systems), requires one-time human confirmation of column mappings, and reconciles them against signed `grove-packet.v1` decisions—without vendor lock-in or silent AI guesswork.

---

## 1. Motivation

`RFC-0001` defines how a human's offline **Garden** emits a signed, selectively redactable `grove-packet.v1` record. Inside a real organization, however, a **Private Grove** also has to compare those human decisions against exports from existing systems of record (**the Hands**):

* An inventory manager drops in `assets.csv` (seats, hardware, licenses).
* Finance or procurement drops in `purchase_orders.csv` or an invoice export.
* IT support or operations drops in `tickets.csv` (provisioning, offboarding, incidents).

Hardcoding specific SaaS vendors (ServiceNow, Jira, SAP, Jamf, etc.) breaks portability. Conversely, asking an LLM to silently infer column meanings and compute counts violates **Rule 2** (*counts and checks are plain code; same input, same output, zero model calls*).

`RFC-0002` solves this with three plain-code steps: **Deterministic Header Sniffing → Human-Confirmed Mapping Profile → Deterministic Cross-Slot Reconciliation**.

---

## 2. Canonical Organizational Tree Slots

A Grove organizes departmental inputs into a simple, vendor-neutral tree. Implementations SHOULD support these three core slots and MAY register additional organization-specific slots using the `org.<domain>` naming pattern (e.g., `org.hr`, `org.facilities`, `org.compliance`):

| Slot ID | Department / Domain | Core Canonical Fields |
|---|---|---|
| `org.inventory` | Asset & license inventory | `asset_id` (or `team`), `product`, `active_qty`, `status` |
| `org.procurement` | Purchase orders & invoices | `doc_id` (`po_number`/`invoice_id`), `vendor`, `product`, `billed_qty`, `contracted_qty`, `unit_cost`, `status` |
| `org.ticketing` | Support, provisioning & offboarding | `ticket_id`, `product`, `category`, `status`, `opened_at` |

Every imported file stays **read-only inside the Grove**. A Grove never silently writes back to the upstream system of record.

---

## 3. Deterministic Header Sniffing (Zero LLM)

When a CSV or JSON table arrives, the Grove MUST classify it deterministically:

1. **Header Normalization:** For each column name, trim whitespace, lowercase ASCII characters, replace runs of non-alphanumeric characters with `_`, and strip leading/trailing `_`.
   * Example: `"Invoice #"` → `"invoice"`, `"Billed Seats"` → `"billed_seats"`.
2. **Header Fingerprint:** Compute the SHA-256 of the JCS-canonical JSON array of normalized headers:
   ```text
   header_sha256 = "sha256:" + hex(sha256(JCS(normalized_headers)))
   ```
3. **Synonym Matching:** Match normalized headers against deterministic synonym tables for each registered slot (`org.inventory`, `org.procurement`, `org.ticketing`, or custom profiles).
4. **Proposal Only (No Silent Ingestion):** Sniffing produces a **candidate slot** and **candidate column map** with a deterministic score (`matched_required / total_required`). A Grove MUST NOT reconcile an unconfirmed header fingerprint silently.

---

## 4. Human-Confirmed Mapping Profile (`grove-mapping.v1`)

Before a new export shape enters automated reconciliation, a human confirms the proposed column map **once**:

```json
{
  "format": "grove-mapping.v1",
  "slot": "org.procurement",
  "source_label": "Quarterly Vendor Invoices",
  "header_sha256": "sha256:...",
  "confirmed_by_operator": "procurement-admin",
  "confirmed_at": "2026-12-12T19:00:00Z",
  "columns": {
    "doc_id": "invoice_id",
    "vendor": "vendor",
    "product": "product",
    "billed_qty": "billed_seats",
    "contracted_qty": "contracted_seats",
    "status": "status"
  }
}
```

### Schema-Drift Safety Rule
If an upstream export later renames, reorders, drops, or adds columns, its `header_sha256` changes. The Grove MUST flag the file as **`UNCONFIRMED_SCHEMA_DRIFT`** and pause reconciliation for that file until a human reviews and confirms the updated mapping.

### Trust Boundary (Draft 0.1 Scope)
In **Draft 0.1**, `grove-mapping.v1` profiles and raw departmental CSV exports are **unsigned local operator configuration**—`confirmed_by_operator` is a plain local audit label, NOT a cryptographic Ed25519 attestation. Implementations MUST NOT present unsigned CSV mappings or rows as cryptographically signed. Wrapping mapping confirmations and intake batch digests inside signed `RFC-0001` packets (with a dedicated core kind or `grove:config` op) is deferred to **Draft 0.2**.

---

## 5. Cross-Slot Reconciliation & Contradiction Visibility

Once inputs are verified and mapped, reconciliation runs in **plain deterministic code**:

1. **Verify human packets first:** Every `RFC-0001` `grove-packet.v1` decision entering the run MUST pass strict ID + Ed25519 signature verification before its claims are read.
2. **Join by canonical keys** (e.g., `product`, `doc_id`, `asset_id`) across slots (`org.inventory`, `org.procurement`, `org.ticketing`).
3. **Surface contradictions loudly:** Whenever two slots disagree—for example, `org.procurement` bills `105` seats while `org.inventory` records `100` active seats and `org.ticketing` holds `4` open offboarding tickets—the Grove emits a deterministic finding with exact row references and counts. Contradictions MUST NOT be hidden or averaged away.

---

## 6. Linking an Organization's Own Compute (Read-Only)

Organizations that already operate internal LLM compute (local Ollama, vLLM, Azure OpenAI, Bedrock, etc.) can feed the Grove's **verified, deterministic reconciliation report** into their model as a fenced `gp-render-v1`-style read-only context block:

* The LLM receives **verified packet IDs, exact deterministic totals, and explicit contradictions**—never unverified raw dumps or write credentials.
* Any draft summary, email, or action plan produced by the LLM cites the verified `gp1:sha256:...` packet IDs and returns to a human for approval before touching any external system (**the Hands**).

---

## 7. Reference Demo

A zero-dependency runnable reference implementation of `RFC-0002` lives in [`examples/mini-grove/`](../examples/mini-grove/). It verifies the live Garden-emitted packet from [`examples/garden-to-forest/`](../examples/garden-to-forest/), sniffs and validates three synthetic CSV exports (`assets.csv`, `purchase_orders.csv`, `tickets.csv`), reconciles the seat discrepancy deterministically, and outputs a clean read-only briefing block for an org's own LLM.
