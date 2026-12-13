# grove-packet v1.2 Conformance Delta Pack (Optional Extensions)

> **Status -- Optional Department & Audit Extensions (Milestones 6-7):** You do **not** need this pack to implement **`v1 Core`** (signed packets + `_sd` selective disclosure; start with `conformance/v1.1/vectors/14-*.json` and `examples/garden-to-forest/`). These four extension suites are maintained and tested in CI, and held as optional extensions until real single-user and team pilots confirm which threats require them.

This pack vectors the last four extension areas of **RFC-0001: grove-packet.v1 (Draft 0.2) section 13.2**:

| File | Area | RFC sections |
|---|---|---|
| `vectors/15-fork-quarantine.json` | Identical-resend acks, fork detection, quarantine that survives self-rotation (Q8), 2-Keeper clearance, permanent retirement, offline fork proofs, replica order independence | 4.8, 4.9, 6.4-6.5, 13.4 Q8 |
| `vectors/16-predicates.json` | `gp-pred-v1`: all 10 detectors (positive and negative), closed parameter schemas, `E_PRED` rejections (including Draft 0.1 `expr`), exact decimals, deterministic ordering, evidence tiers | 7.2, 7.3, 8.2, 10.1, 10.2 |
| `vectors/17-vault-aead.json` | Vault `AEAD_AES_256_GCM`: NIST CAVP and GCM-spec known answers, RFC 5116 limits, `gp-vault-v1` records with AAD binding, tamper rejections, nonce and key uniqueness, crypto-shredding round trip with vault-free replay | 8.1, 8.4, 8.5; RFC 5116; SP 800-38D |
| `vectors/18-merkle-ring2.json` | RFC 9162 tree heads (sizes 0, 1, 2, 3, 4, 7, 8, 15, 16), inclusion and consistency proofs (valid and tampered), second-preimage domain separation, Keeper co-signed Ring 2 checkpoints, signed split-view detection | 2, 4.10, 6.1; RFC 9162 2.1 |

With v1.0 and v1.1, this completes every row of the section 13.2 table.

## Layout and licenses

Unzip directly into `conformance/v1.2/`. The repository's `verify.py` already runs `cross_check_v12.py` when it finds it there.

| Path | What it is | License |
|---|---|---|
| `vectors/15..18-*.json` | Test vectors (each file also says `"license": "CC0-1.0"`) | CC0-1.0 |
| `python/gp_v12.py` | Self-contained reference core: v1.1 core plus the four v1.2 areas, including pure-Python AES-256-GCM | Apache-2.0 |
| `python/gp_v12_cli.py`, `python/run_v12.py` | CLI and vector runner | Apache-2.0 |
| `js/gp_v12.mjs`, `js/gp_v12_cli.mjs`, `js/run_v12.mjs` | Node core (AES-GCM via `node:crypto`), CLI and runner | Apache-2.0 |
| `cross_check_v12.py` | Two-way Python/Node cross-check (exit 0 only on 100%) | Apache-2.0 |
| `tools/gen_vectors_v12.py` | Regenerates all four vector files byte-identically (`--check` compares against disk) | Apache-2.0 |
| `tools/mutate_v12.py` | Plants 44 deliberate bugs and requires the suite to catch each one | Apache-2.0 |
| `tools/cavp_gcm256_subset.py` | 112 NIST CAVP AES-256-GCM vectors used by the generator (NIST test data) | Apache-2.0 wrapper |
| `SHA256SUMS` | Checksums of every other file | - |

Zero dependencies: Python 3.9+ standard library and Node 18+ built-ins only. Every source and vector file is pure ASCII (`\uXXXX` escapes) with LF line endings. All CLIs accept `--flag=value` and write raw bytes (`sys.stdout.buffer`, `fs.writeSync`). All data is synthetic: `example.invalid` hosts, TEST-NET addresses (192.0.2.0/24), tree-named members (`m-ash`, `m-birch`, ...). Seeds and keys in the vectors are public test material; never reuse them.

## Run it

```sh
python3 cross_check_v12.py                  # both runners + two-way checks (Windows: py -3)
python3 python/run_v12.py                   # Python runner alone
node    js/run_v12.mjs                      # Node runner alone
python3 tools/gen_vectors_v12.py --check    # vectors regenerate byte-identically
python3 tools/mutate_v12.py                 # 44/44 planted bugs must be caught
python3 cross_check_v12.py --node=/path/to/node18/bin/node
```

`cross_check_v12.py` requires both runners to pass with the same check count and byte-identical computed outputs. It then runs:

- **Live AES-256-GCM.** Fresh random keys, nonces, AAD and plaintexts are sealed in Python and opened in Node, and the reverse. Some keys and nonces are forced to start with `-`. Sealed bytes must match, and tampering must be rejected identically. The same is done for `gp-vault-v1` records with wrong epoch, pointer and grove.
- **Merkle proofs in both directions.** Over random leaf sets, Python proves and Node verifies, and the reverse, for inclusion and consistency proofs. Tampered proofs and split views must be rejected identically.
- **Predicates, signatures and CLI cases.** Every predicate case runs through both CLIs, every vector signer re-signs through both, and every CLI case runs through both.
- **v1.1 regression.** In the repository layout, the complete v1.1 cross-check is re-run against the v1.2 engines. This proves that v1.2 changes no v1.1 result. A standalone unzip skips this step and reports that it did.

## Verified results

Measured in the build environment (Linux x86-64) from a clean unzip:

| | Node 22.23.5 |
|---|---|
| Python 3.11.18 | 1069/1069 + 1069/1069, cross-check 627/627 |
| Python 3.12.3 | 1069/1069 + 1069/1069, cross-check 627/627 |
| Python 3.13.18 | 1069/1069 + 1069/1069, cross-check 627/627 |

In the repository (`python3 verify.py`): v1.0, v1.1 and v1.2 all pass, and the v1.2 cross-check adds the v1.1 regression (628/628, with v1.1's own 127/127 passing on the v1.2 engines).

Not yet measured: **Python 3.9 and Node 18 were not available in the build environment.** The code avoids newer APIs, and every Python file parses under the 3.9 grammar (`ast.parse(feature_version=(3, 9))`). Please run the matrix below before merging. Windows and macOS were also not available. Byte parity there rests on the raw-bytes I/O rules and on CI.

Extra AES evidence (not shipped): the pure-Python AES-256-GCM passes all 7,875 vectors of NIST CAVP `gcmEncryptExtIV256.rsp` and all 1,125 128-bit-tag cases of `gcmDecrypt256.rsp`. It also matches OpenSSL on 200 random cases.

Mutation check (`tools/mutate_v12.py`): 44/44 planted bugs are caught. Examples include: disabling fork detection; letting a pending rotation escape quarantine; single-Keeper clearance; not retiring the forked key; treating resends as duplicates; skipping the GCM tag check; swapping the GHASH length block; breaking AES MixColumns; accepting non-96-bit nonces; dropping the pointer or epoch from the vault AAD; keeping the data key after shredding; floating-point decimals; accepting undeclared predicate parameters; allowing detectors on erasable fields; letting open-world `not_detected` restore a claim; suppressing a Field contradiction; sorting findings wrongly; dropping leaf/node domain separation; unbounded inclusion-proof length; and counting checkpoint devices instead of members. Each mutant runs in both runtimes where it applies.

## Rules this pack pins (proposed text for RFC Draft 0.3)

The suite is the final authority (section 13.2). Where Draft 0.2 left a choice open, these vectors make one. Each choice is listed so the prose can catch up.

**Fork quarantine (15).**

- **Identical resends.** The resend check runs after signature verification (step 5) and before enrollment, so a quarantined or retired key's earlier packets are still acked. A byte-identical resend appends nothing and returns the original ack: the outcome is `E_CHAIN`, and the original `{log_index, packet}` comes back as `ack`. The same `id` with different (still valid) signature bytes is `E_CHAIN` with no ack.
- **Forks.** A fork is the same key and an already-accepted `seq` with a different `id`, after steps 1-9 pass. Only validly signed, correctly addressed packets count; for example, a stale signature is `E_SIG`, not a fork. The fork packet is appended as evidence with `"intake": {"fork": {"key", "seq", "with"}}`. It does not advance the chain, and no kind rules run on it.
- **The quarantine record.** It lands in a new state member, `quarantine`: `{forked key: {member_id, device_id, seq, packets[2], keys, from, cleared_at, cleared_by}}`. `state.quarantine` is present only once a fork exists, so every v1.1 `state_hash` is unchanged.
- **What survives (Q8).** Quarantine covers the forked key and every successor of a pending self-rotation. A quarantined key's packets are rejected with `E_KEY_QUARANTINED`. Its self-rotation, or a Keeper rotation of it, is rejected with `E_QUARANTINE_SURVIVES_ROTATE`. Any single `retire` of it, by a Keeper or by the member's own other device, is rejected with `E_SOD_KEEPER_QUORUM`.
- **Clearance and after.** Clearance is a new `grove:config` op, `clear_quarantine` `{key}`, approved under R3 (`keeper_quorum` distinct Keeper members, none of them the proposer). It retires every covered key at k+1 with `reason: "forked"` and applies the K3 floor. Afterwards the key is `E_KEY_REVOKED`, and a Keeper may enroll a fresh key for the device.
- **"Across every Grove."** The vectors read this phrase as replica and verifier convergence. Fork proofs are self-certifying offline (`verify_fork_proof`), and replicas that see the pair in either order record identical quarantine records. Device keys are per-Grove (section 6.2), so no single key spans Groves.
- **Conflict with section 4.9.** Section 4.9 still says "only a Keeper retire or rotate clears it". The pack follows Q8, so 4.9 needs that sentence replaced.

**Predicates (16).**

- **Table model.** The Reconciler view is a set of observations `{entity, key, field, source, log_index, value | tag}` plus the pack, with entity sets and their `closed_world` flags, per-field authority rankings and `erasable` fields. An erasable value appears only as `{"tag": t}`, so detectors compare tags and never plaintext.
- **Current value.** It is the first ranked source that has a value. If the field has no ranking, it is the latest observation. A closed-world universe is the declared keys plus the observed keys.
- **Finding order.** Findings sort by the bytes of their JCS form. `ledger_gap` emits ranges `{partition, from, to}`, and its count is the number of missing integers.
- **Decimals.** Decimals are `-?[0-9]+(\.[0-9]{1,18})?` strings or JSON integers, computed as scaled integers. Decimal parameters must be strings (a JSON `0.5` is `E_PRED`). Non-decimal values are skipped by `aggregate_variance` and caught by `data_quality`.
- **Detectors.** `data_quality` takes `rule` plus `arg`, except that `required` takes no `arg`. `where` may not test erasable fields. `missing_record` on an open-world set, `claim_check` on an unknown contract and `field_authority_drift` on an unranked field are all `E_PRED`.
- **Assurance.** Every result carries `assurance`: `detected`, `absent` (closed world) or `not_detected` (open world).
- **Evidence tiers.** **T1:** a `survived_validation` backed by an open-world probe that found nothing cannot move a claim (the claim keeps its status and is flagged). **T2:** if live Field evidence makes the contract's own predicate fail, the claim is `falsified`, and no receipt can suppress it.

**Vault (17).**

- **AAD.** Records are `gp-vault-v1` `{v, alg, digest, grove, epoch, packet, pointer, nonce, ct, tag}`. AAD = `ASCII("grove-packet.v1/vault\n") || JCS({digest, epoch, grove, packet, pointer})`. This **extends section 8.1**, which says AAD = ASCII digest. The digest is still bound, and so are grove, epoch, packet and pointer, as this pack's brief required. Section 8.1 needs updating to match.
- **Error codes.** `E_VAULT_KEY` (key not 32 bytes), `E_VAULT_NONCE` (nonce not 12 bytes), `E_VAULT_TAG` (tag not 16 bytes), `E_VAULT_AUTH` (authentication failed), `E_VAULT_DIGEST` (plaintext is not the committed disclosure), `E_VAULT_RECORD` (shape), `E_VAULT_SHREDDED` (data key destroyed), `E_VAULT_NONCE_REUSE` and `E_VAULT_KEY_REUSE`.
- **Test DRBG.** Vectors draw data keys and nonces from a public test DRBG (`vault.drbg`). Real Intakes MUST use a CSPRNG.
- **What the vault does not touch.** The vault is outside `state_hash`: the same packets through a plaintext test vault give the same state, and replay without any vault reproduces every checkpoint.

**Merkle and Ring 2 (18).**

- **Leaves and edge cases.** Leaf *i* is `JCS(entry_i)`, the same bytes the section 4.10 hash chain hashes. Consistency with `m = n` needs an empty proof and equal roots. With `m = 0` it needs an empty proof and the empty-tree root.
- **Tree size.** An inclusion proof alone does not bind `tree_size` for left-subtree leaves (vector `size-not-bound-by-proof`). The size must come from the signed checkpoint.
- **Checkpoint envelope.** A Ring 2 checkpoint is `{v: "gp-checkpoint-v1", grove, ring, log_size, head, root, state_hash, time}`. It is co-signed over `ASCII("grove-packet.v1/checkpoint\n") || SHA-256(JCS(checkpoint))` by Keeper device keys that are active and not quarantined at `log_size`, with at least `keeper_quorum` distinct members (K1).
- **Checkpoint codes.** `E_CHECKPOINT_SIG`, `E_CHECKPOINT_QUORUM` and `E_CHECKPOINT_MISMATCH` cover failures; a Ring 1 Grove's checkpoint is `E_AUDIENCE`. This replaces section 4.10's single "Grove operating key" for Ring 2, because the brief asked for verification against Keeper enrollment. Two validly co-signed checkpoints of one size with different roots are a signed split view.
- **Merkle codes.** `E_MERKLE_INDEX`, `E_MERKLE_PROOF` and `E_MERKLE_ENCODING`.

**New section 11 codes in total:** `E_KEY_QUARANTINED`, `E_QUARANTINE_SURVIVES_ROTATE`, the nine `E_VAULT_*` codes listed above, the three `E_MERKLE_*` codes, and the three `E_CHECKPOINT_*` codes.

## Upstream edits for this PR

1. `CONFORMANCE-HASHES.md`, add to the summary table:

   ```text
   | `v1.2` | Draft 0.2 final delta: fork quarantine, gp-pred-v1, Vault AEAD, Merkle/Ring 2 (`conformance/v1.2/vectors/`) | 4 | `sha256:17d67f066c0059e926b7f5ac03171a62f47fc6cafb2bcc30d4ed616d638ffb0b` |
   ```

   and a file section:

   ```text
   1fc08aaa039df5097e67caacfba1fe037e58e30f088fb6093338a954d86706e7  15-fork-quarantine.json
   f62db023ed76e778809d96e24a81362cb74b5d0c4e7b1be6cfafb6827e5c1652  16-predicates.json
   6ed6dc091f7a493fb3fe4de486d1afb560e6e863e168af1a30bff597291fc718  17-vault-aead.json
   2ae2f9a83b17af892203a3c66635c0770eaa795b8384e357c49ea9a2b9bfeef2  18-merkle-ring2.json
   ```

   `verify.py` then checks the v1.2 set hash automatically; it needs no code change.
2. Top-level `README.md`: add a `conformance/v1.2` row and say that new Draft 0.2 implementations target `v1.1` and `v1.2` (`v1.0` is the legacy Draft 0.1 archive).
3. RFC: in section 13.2, change "Planned v1.2 set" to **15-18** and drop the dagger note about forks and resends. Add the codes above to section 11. Reconcile sections 4.9, 4.10 and 8.1 with the rules pinned above.
4. CI: `.github/workflows/verify.yml` tests only Python 3.12 and Node 22. Add 3.9 and 18 to the matrix (for example `python-version: ["3.9", "3.13"]`, `node-version: ["18", "22"]`) to cover the stated floor.

## Caveats

- The Python and Node implementations were written together. They prove cross-runtime determinism, not the independence the v1 freeze needs (section 13.3).
- Several pinned rules above extend or override Draft 0.2 prose (sections 4.9, 4.10, 8.1). The vectors are internally consistent, but the RFC text should change in the same PR, or the vectors should be regenerated after a different decision.
- The NIST subset covers 96-bit and non-96-bit IVs with 128-bit tags only. Truncated tags are outside RFC 5116 `AEAD_AES_256_GCM` and are not vectored.

## Checksums

```sh
sha256sum -c SHA256SUMS            # Linux
shasum -a 256 -c SHA256SUMS        # macOS
```
