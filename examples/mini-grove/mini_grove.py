#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Minimal zero-dependency reference demo of RFC-0002 (Grove Intake Profiles)
paired with RFC-0001 (grove-packet.v1) Ed25519 signature verification.

This is a reference demo, not a turnkey production Grove server. It shows how
an organization's private Grove can:
  1. Verify a signed RFC-0001 packet emitted by a person's offline Garden.
  2. Deterministically sniff departmental CSV exports into canonical org slots
     (org.inventory, org.procurement, org.ticketing) and enforce human-confirmed
     header fingerprints (blocking unconfirmed schema drift).
  3. Reconcile counts in plain deterministic code (zero LLM calls) and surface
     cross-department contradictions loudly.
  4. Emit a clean, fenced gp-render-v1-style read-only context block for the
     organization's own internal LLM compute.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
FOREST_ROOT = HERE.parent.parent
DEFAULT_PACKET = FOREST_ROOT / "examples" / "garden-to-forest" / "sample-decision-packet.json"
DEFAULT_PUB = "NMooYFQM1tCW6KxreUrCw_TwxxCWlQAcffq2GuRVZPg"
DEFAULT_MAPPINGS = HERE / "confirmed-mappings.json"
DEFAULT_INPUTS = HERE / "inputs"

SLOT_SYNONYMS: dict[str, dict[str, set[str]]] = {
    "org.inventory": {
        "asset_id": {"asset_tag", "asset_id", "serial", "serial_number", "device_id"},
        "owner_or_dept": {"department", "dept", "team", "owner", "org_unit"},
        "product": {"product", "software", "app", "service", "license_sku"},
        "active_qty": {"active_seats", "seats", "active_qty", "quantity", "qty", "count"},
        "status": {"status", "state"},
    },
    "org.procurement": {
        "doc_id": {"invoice_id", "invoice", "po_number", "po_id", "order_id"},
        "vendor": {"vendor", "supplier", "merchant"},
        "product": {"product", "software", "item", "service", "sku"},
        "contracted_qty": {"contracted_seats", "contracted_qty", "licensed_seats", "cap"},
        "billed_qty": {"billed_seats", "billed_qty", "invoiced_qty", "quantity"},
        "unit_cost": {"unit_cost_usd", "unit_cost", "price", "rate"},
        "status": {"status", "state"},
    },
    "org.ticketing": {
        "ticket_id": {"ticket_id", "issue_id", "issue_key", "case_id", "incident_id"},
        "category": {"category", "type", "kind", "queue"},
        "product": {"product", "software", "app", "service", "system"},
        "status": {"status", "state"},
        "opened_at": {"opened_at", "created_at", "created", "opened"},
    },
}

REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "org.inventory": ("asset_id", "product", "active_qty", "status"),
    "org.procurement": ("doc_id", "vendor", "product", "billed_qty", "status"),
    "org.ticketing": ("ticket_id", "category", "product", "status"),
}


def normalize_header(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")
    return s


_CTX_ESCAPE_RE = re.compile(r"[\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def esc_ctx(value: Any) -> str:
    s = json.dumps(str(value), ensure_ascii=False)
    return _CTX_ESCAPE_RE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", s)


def parse_int_strict(raw: Any) -> int | None:
    s = str("" if raw is None else raw).strip()
    if not re.fullmatch(r"-?[0-9]+", s):
        return None
    return int(s)


def parse_cents_strict(raw: Any) -> int | None:
    s = str("" if raw is None else raw).strip()
    m = re.fullmatch(r"(-?)([0-9]+)(?:\.([0-9]{1,2}))?", s)
    if not m:
        return None
    sign = -1 if m.group(1) == "-" else 1
    dollars = int(m.group(2))
    cents = int((m.group(3) or "").ljust(2, "0"))
    return sign * (dollars * 100 + cents)


def format_usd_cents(cents: int | None) -> str:
    if cents is None:
        return "n/a"
    neg = "-" if cents < 0 else ""
    ab = abs(cents)
    d, c = divmod(ab, 100)
    return f"{neg}{d}" if c == 0 else f"{neg}{d}.{c:02d}"


def header_fingerprint(raw_headers: list[str]) -> tuple[list[str], str]:
    norm = [normalize_header(h) for h in raw_headers]
    canon = json.dumps(norm, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return norm, "sha256:" + hashlib.sha256(canon).hexdigest()


def sniff_csv(csv_path: Path) -> dict[str, Any]:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        raw_headers = next(reader, [])
    norm, h_sha = header_fingerprint(raw_headers)

    best_slot = None
    best_score = -1.0
    best_map: dict[str, str] = {}

    for slot, fields in SLOT_SYNONYMS.items():
        col_map: dict[str, str] = {}
        for canonical, syns in fields.items():
            for h in norm:
                if h in syns and canonical not in col_map:
                    col_map[canonical] = h
                    break
        req = REQUIRED_FIELDS[slot]
        req_hits = sum(1 for r in req if r in col_map)
        score = req_hits / len(req)
        if score > best_score or (score == best_score and len(col_map) > len(best_map)):
            best_slot = slot
            best_score = score
            best_map = col_map

    mapped_cols = set(best_map.values())
    unmapped = [h for h in norm if h not in mapped_cols]
    return {
        "file": csv_path.name,
        "candidate_slot": best_slot if best_score >= 0.75 else "org.unknown",
        "confidence": round(best_score, 3),
        "header_sha256": h_sha,
        "normalized_headers": norm,
        "proposed_columns": best_map,
        "unmapped_columns": unmapped,
    }


def load_rows_with_mapping(csv_path: Path, mapping: dict[str, Any]) -> list[dict[str, str]]:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        raw_headers = next(reader, [])
        norm, actual_sha = header_fingerprint(raw_headers)
        if actual_sha != mapping["header_sha256"]:
            raise ValueError(
                f"UNCONFIRMED_SCHEMA_DRIFT for {csv_path.name}: "
                f"expected {mapping['header_sha256']}, got {actual_sha}"
            )
        idx = {h: i for i, h in enumerate(norm)}
        cols: dict[str, str] = mapping["columns"]
        missing_cols = [col_name for col_name in cols.values() if col_name not in idx]
        if missing_cols:
            raise ValueError(
                f"UNCONFIRMED_SCHEMA_DRIFT for {csv_path.name}: "
                f"confirmed mapping references missing column(s): {missing_cols}"
            )
        out: list[dict[str, str]] = []
        for row in reader:
            if not any(cell.strip() for cell in row):
                continue
            rec: dict[str, str] = {}
            for canonical, col_name in cols.items():
                pos = idx[col_name]
                rec[canonical] = row[pos].strip() if pos < len(row) else ""
            out.append(rec)
        return out


def verify_garden_packet(packet_path: Path, pub_b64u: str) -> dict[str, Any]:
    cli = FOREST_ROOT / "conformance" / "v1.1" / "python" / "gp_cli.py"
    raw = packet_path.read_bytes()
    proc = subprocess.run(
        [sys.executable, str(cli), "verify", f"--pub={pub_b64u}"],
        input=raw,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise SystemExit(
            f"FAILED: Garden packet verification failed: "
            f"{proc.stdout.decode('utf-8', 'replace').strip()} {proc.stderr.decode('utf-8', 'replace').strip()}"
        )
    pkt = json.loads(raw.decode("utf-8"))
    return {
        "verified": True,
        "cli_output": proc.stdout.decode("utf-8").strip(),
        "packet": pkt,
    }


def reconcile(inputs_dir: Path, mappings_path: Path, packet_path: Path, pub_b64u: str) -> dict[str, Any]:
    pkt_check = verify_garden_packet(packet_path, pub_b64u)
    confirmed = json.loads(mappings_path.read_text(encoding="utf-8"))
    by_sha = {m["header_sha256"]: m for m in confirmed["profiles"]}

    slotted: dict[str, list[dict[str, str]]] = {
        "org.inventory": [],
        "org.procurement": [],
        "org.ticketing": [],
    }
    intake_log: list[dict[str, Any]] = []

    for csv_file in sorted(inputs_dir.glob("*.csv")):
        sniff = sniff_csv(csv_file)
        profile = by_sha.get(sniff["header_sha256"])
        if not profile:
            raise ValueError(
                f"UNCONFIRMED_SCHEMA_DRIFT for {csv_file.name}: "
                f"candidate={sniff['candidate_slot']} sha={sniff['header_sha256']} has no human-confirmed mapping"
            )
        rows = load_rows_with_mapping(csv_file, profile)
        slotted.setdefault(profile["slot"], []).extend(rows)
        intake_log.append(
            {
                "file": csv_file.name,
                "slot": profile["slot"],
                "source_label": profile["source_label"],
                "header_sha256": profile["header_sha256"],
                "rows": len(rows),
                "mapping_status": "confirmed",
            }
        )

    # Deterministic per-product rollups (zero LLM, exact integer cents, never coerce 0/invalid to billed)
    active_by_product: dict[str, int] = {}
    inv_invalid_by_product: dict[str, int] = {}
    for r in slotted["org.inventory"]:
        if r.get("status", "").lower() == "active":
            prod = r["product"]
            qty = parse_int_strict(r.get("active_qty"))
            if qty is None:
                inv_invalid_by_product[prod] = inv_invalid_by_product.get(prod, 0) + 1
            else:
                active_by_product[prod] = active_by_product.get(prod, 0) + qty

    open_reclaims_by_product: dict[str, list[str]] = {}
    for r in slotted["org.ticketing"]:
        if r.get("status", "").lower() == "open" and "reclaim" in r.get("category", "").lower():
            open_reclaims_by_product.setdefault(r["product"], []).append(r["ticket_id"])

    findings: list[dict[str, Any]] = []
    for r in slotted["org.procurement"]:
        prod = r["product"]
        data_errors: list[str] = []
        billed = parse_int_strict(r.get("billed_qty"))
        if billed is None:
            data_errors.append("invalid_billed_qty")
        contracted: int | None = None
        if "contracted_qty" in r:
            contracted = parse_int_strict(r.get("contracted_qty"))
            if contracted is None:
                data_errors.append("invalid_contracted_qty")
        unit_cost_cents: int | None = 0
        if "unit_cost" in r and str(r.get("unit_cost", "")).strip() != "":
            unit_cost_cents = parse_cents_strict(r.get("unit_cost"))
            if unit_cost_cents is None:
                data_errors.append("invalid_unit_cost")
        if prod in inv_invalid_by_product:
            data_errors.append("invalid_active_qty")

        active = active_by_product.get(prod, 0)
        reclaim_tickets = open_reclaims_by_product.get(prod, [])
        over_contract = (billed - contracted) if (billed is not None and contracted is not None) else None
        over_active = (billed - active) if billed is not None else None
        var_cents = (over_contract * unit_cost_cents) if (over_contract is not None and unit_cost_cents is not None) else None
        if data_errors or (over_contract is not None and over_contract != 0) or (over_active is not None and over_active != 0) or reclaim_tickets:
            findings.append(
                {
                    "product": prod,
                    "doc_id": r["doc_id"],
                    "vendor": r["vendor"],
                    "contracted_seats": contracted,
                    "billed_seats": billed,
                    "active_inventory_seats": active,
                    "billing_variance_seats": over_contract,
                    "billing_variance_cents": var_cents,
                    "billing_variance_usd": format_usd_cents(var_cents),
                    "open_offboarding_tickets": reclaim_tickets,
                    "projected_seats_after_reclaim": active - len(reclaim_tickets),
                    "data_errors": data_errors,
                }
            )

    body = pkt_check["packet"].get("body") or {}
    if "choice" in body:
        raise ValueError("E_SCHEMA: legacy body.choice is forbidden in RFC-0001 §3.3 (use canonical 'chosen')")
    chosen_val = body.get("chosen", "[withheld]")
    if isinstance(body.get("rationale"), str):
        rationale_clear = True
        rationale_val = body["rationale"]
    elif body.get("_sd"):
        rationale_clear = False
        rationale_val = "[withheld]"
    else:
        rationale_clear = False
        rationale_val = "[not provided]"

    return {
        "garden_packet": {
            "id": pkt_check["packet"]["id"],
            "issuer": pkt_check["packet"]["issuer"]["key"],
            "question": body.get("question", "[withheld]"),
            "chosen": chosen_val,
            "rationale_clear": rationale_clear,
            "rationale": rationale_val,
            "verified": True,
        },
        "intake": intake_log,
        "findings": findings,
    }


def render_org_tree(report: dict[str, Any]) -> str:
    gp = report["garden_packet"]
    lines = [
        "PRIVATE GROVE — DETERMINISTIC ORG TREE & RECONCILIATION (REFERENCE DEMO)",
        "========================================================================",
        "The Forest (RFC-0001 + RFC-0002)  <-- public-domain schemas & rules",
        " └── Private Grove (self-hosted inside org walls)",
        f"     ├── [Human Decision · RFC-0001] {gp['id'][:28]}... (Ed25519 OK, chosen={esc_ctx(gp['chosen'])})",
    ]
    for item in report["intake"]:
        lines.append(
            f"     ├── [{item['slot']}] {esc_ctx(item['file'])} -> {item['rows']} rows "
            f"(mapping confirmed: {item['header_sha256'][:19]}...)"
        )
    lines.append("     └── [Deterministic Findings (zero LLM)]")
    for f in report["findings"]:
        var_seats = f["billing_variance_seats"]
        sign_seats = f"+{var_seats}" if (var_seats is not None and var_seats > 0) else str("n/a" if var_seats is None else var_seats)
        err_note = f" [data_errors: {', '.join(f['data_errors'])}]" if f.get("data_errors") else ""
        lines.append(
            f"         * {esc_ctx(f['product'])} ({esc_ctx(f['doc_id'])}): billed {f['billed_seats']} vs contracted "
            f"{f['contracted_seats']} vs active inventory {f['active_inventory_seats']} "
            f"({sign_seats} seats / ${f['billing_variance_usd']} variance){err_note}"
        )
        if f["open_offboarding_tickets"]:
            tix = ", ".join(esc_ctx(t) for t in f["open_offboarding_tickets"])
            lines.append(
                f"           Open offboarding reclaim tickets: {len(f['open_offboarding_tickets'])} "
                f"({tix}) -> projected active seats after reclaim: "
                f"{f['projected_seats_after_reclaim']}"
            )
    return "\n".join(lines)


def render_for_internal_llm(report: dict[str, Any]) -> str:
    gp = report["garden_packet"]
    rat_out = esc_ctx(gp["rationale"]) if gp.get("rationale_clear") else gp["rationale"]
    lines = [
        "````gp-grove-context-v1",
        "note: Deterministic, read-only reconciliation summary for an organization's own internal LLM.",
        "note: Counts were computed in plain code. Cite the exact gp1 packet id; never invent ids.",
        f"> verified_decision_packet: {esc_ctx(gp['id'])}",
        f"> verified_signer: {esc_ctx(gp['issuer'])}",
        f"> question: {esc_ctx(gp['question'])}",
        f"> human_choice: {esc_ctx(gp['chosen'])}",
        f"> rationale: {rat_out}",
    ]
    for item in report["intake"]:
        lines.append(
            f"> intake_slot: {esc_ctx(item['slot'])} | file={esc_ctx(item['file'])} | "
            f"rows={item['rows']} | header={esc_ctx(item['header_sha256'])}"
        )
    for f in report["findings"]:
        tix = "[" + ",".join(esc_ctx(t) for t in f["open_offboarding_tickets"]) + "]"
        errs = ""
        if f.get("data_errors"):
            errs = " data_errors=[" + ",".join(esc_ctx(e) for e in f["data_errors"]) + "]"
        billed = "invalid" if f["billed_seats"] is None else f["billed_seats"]
        contracted = "n/a" if f["contracted_seats"] is None else f["contracted_seats"]
        var_seats = "n/a" if f["billing_variance_seats"] is None else f["billing_variance_seats"]
        lines.append(
            f"> contradiction: product={esc_ctx(f['product'])} doc={esc_ctx(f['doc_id'])} billed={billed} "
            f"contracted={contracted} active_inventory={f['active_inventory_seats']} "
            f"variance_seats={var_seats} variance_usd={f['billing_variance_usd']} "
            f"open_reclaim_tickets={tix}{errs}"
        )
    lines.append("````")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="RFC-0002 Mini-Grove Reference Demo (zero dependencies)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_sniff = sub.add_parser("sniff", help="Deterministically classify CSV files and print header fingerprints")
    p_sniff.add_argument("files", nargs="+", type=Path)

    for name in ("reconcile", "render-for-llm", "demo"):
        p = sub.add_parser(name, help=f"Run {name}")
        p.add_argument("--inputs", type=Path, default=DEFAULT_INPUTS)
        p.add_argument("--mappings", type=Path, default=DEFAULT_MAPPINGS)
        p.add_argument("--packet", type=Path, default=DEFAULT_PACKET)
        p.add_argument("--pub", default=DEFAULT_PUB)

    args = ap.parse_args()
    if args.cmd == "sniff":
        print(json.dumps([sniff_csv(p) for p in args.files], indent=2))
        return 0

    report = reconcile(args.inputs, args.mappings, args.packet, args.pub)
    if args.cmd == "reconcile":
        print(json.dumps(report, indent=2))
    elif args.cmd == "render-for-llm":
        print(render_for_internal_llm(report))
    else:
        print(render_org_tree(report))
        print()
        print(render_for_internal_llm(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
