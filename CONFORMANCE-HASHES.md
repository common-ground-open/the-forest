# Conformance Vector-Set Hashes

Each conformance vector set is identified by its canonical SHA-256 digest—computed over the sorted `sha256sum`-format lines (`<hex>  <filename>\n`, UTF-8, LF) of every `.json` file in that set.

New Draft 0.2 implementations target **`v1 Core`** first (`conformance/v1.1/vectors/14-cli-portability.json`, `_sd` disclosure verification, and `examples/garden-to-forest/`), then opt into named extensions (`v1.1` vectors `12`–`13` for Team Pilot; `v1.2` vectors `15`–`18` for Department & Audit) plus the relevant regression checks in `conformance/checks/`. (`v1.0` is retained as the legacy Draft 0.1 archive.) A conformance claim names the profile and role (`Verifier`, `Sender`, or `Receiver`) and the exact vector-set hash(es) passed (see [`GOVERNANCE.md`](GOVERNANCE.md)).

## Summary

| Set | Scope | Files | Set SHA-256 |
|---|---|---:|---|
| `v1.1` | **Draft 0.2 (`v1 Core` + Team Pilot):** CLI & wire strictness (`14`), plus Team Pilot role binding, K1 liveness, and match epochs (`12`–`13`) (`conformance/v1.1/vectors/`) | 3 | `sha256:505e861445018b0770d6a7ba9d4e95850b60a51655508eb72ec89d13f001afdd` |
| `v1.2` | **Draft 0.2 (Optional Dept/Audit extensions):** fork quarantine, predicates, Vault AES-GCM, Merkle Ring 2 (`15`–`18`) (`conformance/v1.2/vectors/`) | 4 | `sha256:720b10d6e2e4fdb7eab4cc6cdd87c7a8d2f5a1c3431c4f8afeb2e13d47c7afa4` |
| `v1.0` | *Legacy Draft 0.1 archive* (`conformance/v1.0/vectors/`) — conflicts with Draft 0.2 | 12 | `sha256:3bd4318444b11775a827592075af34280f205893abc359ae402785507f688f42` |

## `v1.1` Files (`conformance/v1.1/vectors/`)

```text
a97326cefad3e8944d5828792b190f844fd601f70ed384843352ea78052dceb9  12-role-binding.json
a1e1dc8194e09dde1aafb6d1ff6fd244a90e2487ef7776ab08dd3cac3c869f05  13-match-epoch.json
eff3839784914133ead38b9af26a45c6d0f5fccb2f89a4368f5e6440bfa1ef8c  14-cli-portability.json
```

## `v1.2` Files (`conformance/v1.2/vectors/`)

```text
a5203ea4f0f76330cf6c9a8c9bd7753a698d424b48de88caa1ea143862d7bc7b  15-fork-quarantine.json
f62db023ed76e778809d96e24a81362cb74b5d0c4e7b1be6cfafb6827e5c1652  16-predicates.json
6ed6dc091f7a493fb3fe4de486d1afb560e6e863e168af1a30bff597291fc718  17-vault-aead.json
2ae2f9a83b17af892203a3c66635c0770eaa795b8384e357c49ea9a2b9bfeef2  18-merkle-ring2.json
```

## `v1.0` Files — Legacy Draft 0.1 Archive (`conformance/v1.0/vectors/`)

```text
f9367048d7bf95acb1100a6af433032cef4d6db9714064882e8367e140c1411a  01-jcs.json
ea46c03df69a61297f9dde5cb1cbfd5f0277855991aab65ad9800f4885e00336  02-b64url.json
d0e6911d36817d90f3b86d5d72d1c38c1689ccb8b0769b4d1e1dad848f11db9f  03-ed25519.json
64a395f877c438e3559d7c9b5dac4b22e56c2eebadbed2655d45211c599f6396  04-packet-sign.json
a7bf866d7a511446f29e18d296b8d04d9b5271dcaafb359e260277bf56fad835  05-packet-verify.json
9b47e122a645ae54aa6b34222ce616817c99ce70db711d1ce9da6cc02b3eeb3f  06-sd.json
81f9feab0f2c15291f058380170463d8a7bc9b0ec01b75257706ace079c6b28b  07-chain.json
466119ec34a4f7775097422987dc4ece7bbfb47ec98d67ac2161677e964cc229  08-sod.json
5cfacaaf6dbf3340958919a54f4ddf3a7e2a0609e9402ba71a5f50406fdb344e  09-reconcile.json
828fe6a48c0db8e26271610b7b1c0fc6d711d33e6592c7618b0593ab11624e08  10-guards.json
ebc24d5ca145ac920510c59395a7a6a2214a6d59004cccfd1c799687d6b3f502  11-render.json
c9c03a71826e764a4f1b8ca0e708236e10056c52c22dbd3ec5097c4312fbb2e8  manifest.json
```

## Reproducing Locally

Run `python3 verify.py` (or `py -3 verify.py` on Windows). It recomputes every file and set hash above and fails immediately on any mismatch.
