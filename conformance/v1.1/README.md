# grove-packet v1.1 Conformance Suite (Draft 0.2 Core)

This directory holds the **Draft 0.2 core conformance suite** for [`RFC-0001: grove-packet.v1`](../../spec/RFC-0001-grove-packet-v1.md) in Python 3.9+ stdlib and Node 18+ built-ins. Pair it with [`../v1.2/`](../v1.2/) for complete Draft 0.2 coverage.

| Path | What it is | License |
|---|---|---|
| `vectors/12-role-binding.json` | Keeper-enrolled roles, `issuer.role` spoofing (`E_ROLE_UNENROLLED`), multi-device SoD bypass, R2/R4 by `member_id`, revoked/rotated device keys, Keeper quorum, genesis checks | CC0-1.0 |
| `vectors/13-match-epoch.json` | NUL-framed match tags (including the unframed collision), pointer rules, epoch rotation and re-tag, Vault commitment, key-material-in-log, crypto-shredding, replay parity across 2 epochs | CC0-1.0 |
| `vectors/14-cli-portability.json` | `-`-prefixed keys and seeds, Unicode/emoji/NEL JCS bytes, `gp-render-v1`, UTF-8 LF output, plus strict wire parsing (JSON, base64url, time, Ed25519 §4.7, packets) | CC0-1.0 |
| `python/` | `gp_core.py` (pure-Python Ed25519), `gp_cli.py`, `run_delta.py` (Python 3.9+ stdlib only) | Apache-2.0 |
| `js/` | `gp_core.mjs` (`node:crypto` Ed25519 plus §4.7 pre-checks), `gp_cli.mjs`, `run_delta.mjs` (Node 18+ built-ins only) | Apache-2.0 |
| `cross_check_delta.py` | Two-way Python ↔ Node cross-implementation check | Apache-2.0 |
| `tools/gen_vectors.py` | Regenerates `vectors/` deterministically from the Python reference | Apache-2.0 |

All data is synthetic: `example.invalid` hosts and tree-named members (`m-ash`, `m-birch`, ...). Test seeds in the vectors are public test material; never reuse them.

## Run It

No packages to install. From `conformance/v1.1/`:

```sh
python3 python/run_delta.py          # Python 3.9+ (Windows: py -3)
node    js/run_delta.mjs             # Node 18+
python3 cross_check_delta.py         # Both, cross-checked (127 checks)
```

Every runner exits `0` only when all `344` checks pass. Canonical vector-set SHA-256 hashes live in [`../../CONFORMANCE-HASHES.md`](../../CONFORMANCE-HASHES.md) and are verified automatically by `python3 verify.py` from the repository root (plus GitHub Actions CI across Linux, macOS, and Windows).

## CLI

```sh
python3 python/gp_cli.py tag --key=-BM30Ww0ZrJxZSiduwW67MB7Hse3T6amf3EHldpzEIo --path=/body/value <<< '"u-0193"'
node    js/gp_cli.mjs   verify --pub=-Q7eoYS9qNWdMCyRh4KH63Yul3YfL1HvwR15cVUIrCM < packet.json
```

Commands: `jcs`, `id`, `render`, `tag --key= --path=`, `sign --seed=`, `verify --pub=`. Always pass values as `--flag=value` because base64url values can start with `-`. Exit codes: `0` ok, `1` rejected (reason code on stdout), `2` usage.

## Regenerating Vectors

```sh
python3 tools/gen_vectors.py
```

Output is deterministic; the generator asserts every expected outcome against the Python reference before writing.

## Caveat

The Python and Node runners were written together—they prove cross-runtime determinism across Linux, macOS, and Windows, not independent authorship (`RFC-0001` §13.3).
