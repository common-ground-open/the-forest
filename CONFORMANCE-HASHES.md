# Conformance Vector-Set Hashes

Each conformance vector set is identified by its canonical SHA-256 digest—computed over the sorted `sha256sum`-format lines (`<hex>  <filename>\n`, UTF-8, LF) of every `.json` file in that set.

A conformance claim names the role (`Verifier`, `Sender`, or `Receiver`) and the exact vector-set hash(es) passed (see [`GOVERNANCE.md`](GOVERNANCE.md)).

## Summary

| Set | Scope | Files | Set SHA-256 |
|---|---|---:|---|
| `v1.0` | Core `grove-packet.v1` wire format (`conformance/v1.0/vectors/`) | 12 | `sha256:3bd4318444b11775a827592075af34280f205893abc359ae402785507f688f42` |
| `v1.1` | Draft 0.2 delta extending `v1.0` (`conformance/v1.1/vectors/`) | 3 | `sha256:acd5c08d51dcfc7eeab4d656f54e61297825b1648cdfd7dd00ff8d66b4d3b50c` |

## `v1.0` Files (`conformance/v1.0/vectors/`)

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

## `v1.1` Files (`conformance/v1.1/vectors/`)

```text
03c158afd97c3eaa24b4b3caa8e99af24af9a18061c61c6de0e3e1e98eeea6b7  12-role-binding.json
661ef2cab73c558c1b37ecac58d12748027c23d0480acdc4b2bd5a19cda497ac  13-match-epoch.json
eff3839784914133ead38b9af26a45c6d0f5fccb2f89a4368f5e6440bfa1ef8c  14-cli-portability.json
```

## Reproducing Locally

Run `python3 verify.py` (or `py -3 verify.py` on Windows). It recomputes every file and set hash above and fails immediately on any mismatch.
