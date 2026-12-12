# grove-packet v1.1 upgrade package

This package moves **RFC-0001: grove-packet.v1** from Draft 0.1 to **Draft 0.2 (Pre-Freeze Candidate)** and ships the runnable **v1.1 Conformance Delta Pack** in Python and Node.

| Path | What it is | License |
|---|---|---|
| `RFC-0001-grove-packet-v1-draft02.md` | The complete, self-contained Draft 0.2. Start with §0.1 "Changes from Draft 0.1" | CC0-1.0 |
| `conformance-delta/vectors/12-role-binding.json` | Keeper-enrolled roles, `issuer.role` spoofing, multi-device SoD bypass, R2/R4 by member, revoked/rotated device keys, Keeper quorum, genesis checks | CC0-1.0 |
| `conformance-delta/vectors/13-match-epoch.json` | NUL-framed match tags (including the unframed collision), pointer rules, epoch rotation and re-tag, Vault commitment, crypto-shredding, replay parity across 2 epochs | CC0-1.0 |
| `conformance-delta/vectors/14-cli-portability.json` | `-`-prefixed keys and seeds, Unicode/emoji/NEL JCS bytes, `gp-render-v1`, UTF-8 LF output, plus wire strictness (JSON, base64url, time, Ed25519, packets) | CC0-1.0 |
| `conformance-delta/python/` | `gp_core.py` (pure-Python Ed25519), `gp_cli.py`, `run_delta.py`. Python 3.9+ stdlib only | Apache-2.0 |
| `conformance-delta/js/` | `gp_core.mjs` (Ed25519 via built-in `node:crypto` plus strict pre-checks), `gp_cli.mjs`, `run_delta.mjs`. Node 18+ built-ins only | Apache-2.0 |
| `conformance-delta/cross_check_delta.py` | Two-way cross-implementation check | Apache-2.0 |
| `conformance-delta/tools/gen_vectors.py` | Regenerates the vectors deterministically from the Python reference | Apache-2.0 |
| `LICENSE-SPEC-CC0.txt`, `LICENSE-CODE-APACHE2.txt` | Verbatim license texts | — |
| `SHA256SUMS` | Checksums of every other file | — |

All data is synthetic: `example.invalid` hosts and tree-named members (`m-ash`, `m-birch`, ...). Test seeds in the vectors are public test material; never reuse them.

## Run it

Nothing to install. From the unzipped folder:

```sh
python3 conformance-delta/python/run_delta.py          # python 3.9+
node    conformance-delta/js/run_delta.mjs             # node 18+
python3 conformance-delta/cross_check_delta.py         # both, cross-checked
python3 conformance-delta/cross_check_delta.py --node=/path/to/node18/bin/node
```

On Windows use `py -3` in place of `python3`. Every runner exits 0 only when every check passes.

`cross_check_delta.py` requires both runners to pass 100%, requires their computed outputs to be byte-identical, then signs with a `-`-prefixed seed in Python and verifies in Node (and the reverse), re-signs one packet per vector signer in each CLI and verifies it in the other, and runs every CLI case through both CLIs, comparing stdout bytes, exit codes, LF-only output and UTF-8 validity.

## Verified results

Run from a clean unzip of this archive on Linux x86-64:

| | Node 18.20.8 | Node 22.23.5 |
|---|---|---|
| Python 3.9.25 | 344/344 + 344/344, cross-check 127/127 | 344/344 + 344/344, cross-check 127/127 |
| Python 3.11.18 | 344/344 + 344/344, cross-check 127/127 | 344/344 + 344/344, cross-check 127/127 |
| Python 3.12.3 | 344/344 + 344/344, cross-check 127/127 | 344/344 + 344/344, cross-check 127/127 |
| Python 3.13.18 | 344/344 + 344/344, cross-check 127/127 | 344/344 + 344/344, cross-check 127/127 |

Each cell is the Python runner, the Node runner, then the two-way cross-check. The vectors also regenerate byte-identically from `tools/gen_vectors.py`.

Mutation check: 13 deliberately injected bugs (dropping the NUL separator, comparing device keys instead of `member_id`, honoring `issuer.role`, skipping the small-order or `S < L` checks, lenient base64url, accepting leap seconds, skipping NFC, keeping the old epoch key, not escaping NEL, CRLF output, counting devices for R4, code-point key order) each make the suite fail.

Platform note: a stock platform Ed25519 verifier accepts the identity-key forgery in `14/wire/ed25519/small-order-identity-key`. The Node core therefore runs the strict checks of RFC §4.7 itself before calling `node:crypto`. Windows and macOS were not available in the build environment. The CLIs write raw bytes (`sys.stdout.buffer`, `fs.writeSync(1, ...)`) precisely so that those platforms produce the same bytes; please run the cross-check there and report any difference.

## CLI

```sh
python3 conformance-delta/python/gp_cli.py tag --key=-BM30Ww0ZrJxZSiduwW67MB7Hse3T6amf3EHldpzEIo --path=/body/value <<< '"u-0193"'
node    conformance-delta/js/gp_cli.mjs   verify --pub=-Q7eoYS9qNWdMCyRh4KH63Yul3YfL1HvwR15cVUIrCM < packet.json
```

Commands: `jcs`, `id`, `render`, `tag --key= --path=`, `sign --seed=`, `verify --pub=`. Always pass values as `--flag=value`: base64url values can start with `-`, which the two-token form misreads as an option. Exit codes: 0 ok, 1 rejected (reason code on stdout), 2 usage.

## Regenerating vectors

```sh
python3 conformance-delta/tools/gen_vectors.py
```

Output is deterministic. The generator asserts every intended outcome against the Python reference, so a vector cannot be written unless the reference produces exactly the expected code.

## Checksums

```sh
sha256sum -c SHA256SUMS            # Linux
shasum -a 256 -c SHA256SUMS        # macOS
```

## Caveats

- The Python and Node implementations were written together. They prove cross-runtime determinism, not the independence that the v1 freeze criterion requires (RFC §13.3).
- `gp-pred-v1` detector evaluation, AES-256-GCM vault records, fork quarantine and Ring 2 Merkle proofs are specified in Draft 0.2 but not yet vectored; they are planned for v1.2.
