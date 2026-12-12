# Nurture Your Garden. Tend Your Grove. Steward the Forest.

If you use AI at work, you have already had to decide what is safe to paste into it and where the results should live.

Many AI tools put your private notes, your team's records, and a vendor's servers in one place. When that is fine, use them. **Common Ground** is for when it is not—when you want private thinking to stay private, team numbers to stay verifiable without a model guessing, and no single vendor to own the wire format in between.

**Common Ground** splits the problem into three scales, while leaving your existing tools in charge of real records.

## 1. The Garden (Personal) — Private Thought

Your personal workspace is your **Garden**. It stays on your device. You keep messy notes, pin screenshots, and paint burn-in redaction boxes directly into the pixels.

The Garden never calls a model and makes no network requests. If you want AI help, copy a clean export into whatever local or remote AI you choose and paste the answer back—the citation checker flags any reference that does not match your board.

Nothing leaves your Garden unless you carry it through a mechanical **Export Gate**:

1. **Guards** scan text fields for common secret and personal-data patterns (API keys, emails, IPs). They cannot read text inside images, so redacting screenshots stays your call.
2. **Side effects** are listed in plain language before you confirm.
3. **Approve or Abort** is backed by your device's Ed25519 key. Aborting creates no packet and writes nothing to the outbox.

## 2. A Private Grove (Team) — Shared Team Truth

A **Grove** is any team or organization's own private system that accepts and verifies `grove-packet.v1` packets inside its own walls. *(There is no turnkey Grove app in this repo yet—teams build or adapt their own system against `RFC-0001`.)*

Inside any conforming Grove:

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
