# Nurture Your Garden. Tend Your Grove. Steward the Forest.

If you use AI at work, you have already had to decide what is safe to paste into it and where the results should live.

Many AI tools put your private notes, your team's records, and a vendor's servers in one place. When that is fine, use them. **Common Ground** is for when it is not—when you want private thinking to stay private, team numbers to stay verifiable without a model guessing, and no single vendor to own the wire format in between.

**Common Ground** splits the problem into three scales, while leaving your existing tools in charge of real records.

## 1. The Garden (Just Me) — Private Thought

Your personal workspace is your **Garden**. It stays on your device—just for you, starting with a calm blank slate where you plant seeds, keep private notes, read local files without editor lock-in, and turn on only the add-ons you want (including burn-in screenshot redaction and `a / b / c` decision receipts).

You choose your compute: plug in a local model (Ollama / LM Studio) or your own API key in the **Live Local App** (`app/server.mjs`), or use the zero-network **Offline Air-Gap Edition** (`the-garden.html`) to copy clean exports into any AI and check citations on the way back. In both editions, AI is strictly read-only and never touches your signing key.

Nothing leaves your Garden as a shared receipt unless you explicitly approve and sign it:

1. **Guards** scan text fields for common secret and personal-data patterns (API keys, emails, IPs). They cannot read text inside images, so redacting screenshots stays your call.
2. **Side effects** are listed in plain language before you confirm.
3. **Approve or Abort** is backed by your device's Ed25519 key. Aborting creates no packet and writes nothing to the outbox.

## 2. A Grove (Me & Others) — Shared Truth

A **Grove** is a completely separate shared workspace for **you and others**—from two collaborators tending a project together up to a full enterprise team—that accepts and verifies `grove-packet.v1` packets. *(See the companion [`the-grove`](https://github.com/common-ground-open/the-grove) repository for the zero-dependency v0.1 app, and [`examples/mini-grove/`](examples/mini-grove/) for the standalone `RFC-0002` reference demo.)*

Inside any conforming Grove:

- **Tenders & access control:** You can invite collaborators (**Tenders**) directly, or slot into enterprise IT permissions. Organizations control **what data** you have access to; you decide **how that data is presented** next to your chat.
- **Counts and checks are plain code:** same input, same output, zero model calls.
- **Role lenses** project only the fields each role is allowed to see; withheld fields are never emitted.
- **Contradictions cannot be hidden.** If a manual field check disagrees with an automated result or ticket claim, every role sees the disagreement.
- **The Hands stay separate.** Existing tools remain the systems of record; human-approved changes flow out explicitly instead of silently overwriting production records.
- **AI is optional and read-only.** Turn AI off and every count, signature, and audit trail works identically.

## 3. The Forest (Public) — The Open Standard

A Garden belongs to one person. A Grove belongs to one team or organization. **The Forest** is the public specification and test suite connecting them—with no central root, no shared tenant, and no single owner.

- The wire protocol (`RFC-0001: grove-packet.v1`) and its test vectors are dedicated under **CC0-1.0**, paired with an irrevocable patent non-assert in [`PATENTS.md`](PATENTS.md).
- The reference verifiers and test runners are licensed under **Apache-2.0**.

The format is public domain so no company—ours included—can own how people and teams exchange verified records.
