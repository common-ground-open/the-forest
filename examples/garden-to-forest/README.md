# Garden → Forest 30-Second Verification Demo

`sample-decision-packet.json` is an actual `RFC-0001` Draft 0.2 `grove-packet.v1` envelope emitted by [`the-garden.html`](https://github.com/common-ground-open/the-garden) using a public synthetic test key (`I6wHcKEGAkFgSo5gpHFm4-W0A01O4yHb4Zs0LoWyFUQ`, never use in production).

Notice two things inside `sample-decision-packet.json`:
* The operator’s private `rationale` is **not in the file**—it was withheld as one salted digest inside `body._sd` (padded with 3 decoys to length 4 so observers cannot tell how many fields were withheld).
* `tampered-decision-packet.json` is byte-for-byte identical except someone quietly flipped `"choice": "b"` to `"choice": "a"` after signing.

## Verify Locally (Zero Installs)

Run from the repository root:

### Python 3.9+
```sh
# 1. Valid Garden packet -> exit 0 ("ok gp1:sha256:91592faa...")
python3 conformance/v1.1/python/gp_cli.py verify \
  --pub=I6wHcKEGAkFgSo5gpHFm4-W0A01O4yHb4Zs0LoWyFUQ \
  < examples/garden-to-forest/sample-decision-packet.json

# 2. 1-byte tampered copy -> exit 1 ("E_ID")
python3 conformance/v1.1/python/gp_cli.py verify \
  --pub=I6wHcKEGAkFgSo5gpHFm4-W0A01O4yHb4Zs0LoWyFUQ \
  < examples/garden-to-forest/tampered-decision-packet.json
```

### Node 18+
```sh
# 1. Valid Garden packet -> exit 0 ("ok gp1:sha256:91592faa...")
node conformance/v1.1/js/gp_cli.mjs verify \
  --pub=I6wHcKEGAkFgSo5gpHFm4-W0A01O4yHb4Zs0LoWyFUQ \
  < examples/garden-to-forest/sample-decision-packet.json

# 2. 1-byte tampered copy -> exit 1 ("E_ID")
node conformance/v1.1/js/gp_cli.mjs verify \
  --pub=I6wHcKEGAkFgSo5gpHFm4-W0A01O4yHb4Zs0LoWyFUQ \
  < examples/garden-to-forest/tampered-decision-packet.json
```

On Windows PowerShell, pipe with `Get-Content -Raw examples\garden-to-forest\sample-decision-packet.json | py -3 conformance\v1.1\python\gp_cli.py verify --pub=I6wHcKEGAkFgSo5gpHFm4-W0A01O4yHb4Zs0LoWyFUQ`.

`python3 verify.py` runs both checks automatically on every CI run across Linux, macOS, and Windows.
