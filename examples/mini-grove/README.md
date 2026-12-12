# Mini-Grove Reference Demo (`RFC-0002` + `RFC-0001`)

> **Important:** This is a minimal, zero-dependency **reference demo**—not a turnkey production Grove server. It shows how an organization that already has departmental CSV exports (**the Hands**) and its own internal LLM compute can wire them together using `RFC-0001` and `RFC-0002`.

## What This Demo Shows

1. **Verifies a real Garden decision packet (`RFC-0001`):** Runs `conformance/v1.1/python/gp_cli.py verify` against [`../garden-to-forest/sample-decision-packet.json`](../garden-to-forest/sample-decision-packet.json).
2. **Deterministically classifies org CSV exports (`RFC-0002`):** Sniffs three synthetic departmental exports into canonical org-tree slots without vendor lock-in:
   * `inputs/assets.csv` → `org.inventory` (`100` active seats for `Tool Alpha`)
   * `inputs/purchase_orders.csv` → `org.procurement` (`105` billed seats vs `100` contracted on `INV-2026-4082`)
   * `inputs/tickets.csv` → `org.ticketing` (`4` open offboarding reclaim tickets for `Tool Alpha`)
3. **Enforces human-confirmed column mappings:** Checks every CSV's normalized header SHA-256 against [`confirmed-mappings.json`](confirmed-mappings.json). If an upstream export changes columns unexpectedly, intake stops with `UNCONFIRMED_SCHEMA_DRIFT` instead of silently mis-counting.
4. **Reconciles in plain code & prepares read-only LLM context:** Flags the `+5` seat (`$1,000`) billing mismatch and `4` open offboarding tickets deterministically, then prints a fenced read-only context block ready for whatever internal LLM (Ollama, vLLM, Azure OpenAI, Bedrock) the organization already operates.

## 1. Interactive Browser Demo (Recommended — "Plant the Seed")

Open **[`mini-grove.html`](mini-grove.html)** directly in any modern browser (double-click locally—zero server, zero installs, strict `connect-src 'none'` CSP):

* Starts from a **single calm seed**—send a first note, start as **one person (`My Garden`)**, or start as **an empty company Grove (`Grow Our Grove`)**.
* Click a team chip—or drag-and-drop any real `.csv` or signed `grove-packet.v1` `.json`—to watch **Inventory**, **Procurement**, **IT Support**, and **Finance** sprout live onto the **Org Architecture Tree**, trigger `UNCONFIRMED_SCHEMA_DRIFT` on renamed columns, verify Ed25519 signatures fail-closed (§4.7 pure-JS verifier + enrolled-key allowlist), and grow a clean escaped read-only LLM context block (`gp-grove-context-v1`).

## 2. Terminal CLI Demo (10 Seconds, Zero Installs)

From the root of `the-forest`, first inspect how deterministic header sniffing classifies raw CSV exports:

```sh
python3 examples/mini-grove/mini_grove.py sniff examples/mini-grove/inputs/*.csv
```

Then run the full org-tree reconciliation + read-only internal LLM context block:

```sh
python3 examples/mini-grove/mini_grove.py demo
```

*(On Windows, use `py -3` instead of `python3`.)*

## Try Schema-Drift Protection

Copy `inputs/assets.csv`, rename `"Active Seats"` to `"Seat Count"`, and run `reconcile` against that folder—the demo refuses to guess and halts with `UNCONFIRMED_SCHEMA_DRIFT` until a human confirms the new column mapping.

*All files in `inputs/` are 100% synthetic. Code is `Apache-2.0`; sample fixtures and docs are `CC0-1.0`.*
