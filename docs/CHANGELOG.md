# Changelog — UCAN/varsig

The format is versioned by the `version` field of the EIP-712 domain and by the salt.
This file records what changed between published versions, so a consumer can tell whether
a vector file it holds is still the current one.

## 1.0-rc1 — 2026-12-11

Release candidate, frozen for interoperability. The bytes a wallet signs are unchanged
from 0.1; what changed is what the specification promises and what checks it.

**Normative additions**

- a WebAuthn (P-256) signer for the same envelopes, with the challenge bound to the
  UCAN digest, and four vectors for it (`vectors/webauthn.json`);
- the invocation's own validity window: a future `nbf` and an `exp` later than the
  delegation's are both rejections (`invocation:not-yet-valid`,
  `invocation:outlives-delegation`);
- replay rules for the reference service: the same signed invocation settles once, the
  digest is the idempotency key, and a nonce reused with a different payload is refused;
- §4 now states that the digest is computed over `message`, never `messagePlain`, and that
  a `uint64` above 2^53 is carried as a decimal string.

**Test vectors: 6 → 13**

Added `delegation:expiry-boundary`, `delegation:not-yet-valid`, `delegation:attenuated`
(a two-link chain, checked with `chainNames`), `invocation:not-yet-valid` and
`invocation:outlives-delegation`, plus the receipt vector that was already produced by the
reference service.

**Two more implementations**

`interop/go` (go-ethereum) and `interop/rust` (k256) recompute every digest and recover
every signer with no shared code with the reference or with each other. Both run in CI.
`docs/DIVERGENCES.md` lists the six divergences found while making the three agree.

**Verification**

- `npm test` — 27 tests;
- `node vectors/check.js` — 14/14 vectors;
- `node vectors/check-webauthn.js` — 4/4 WebAuthn vectors;
- `node scripts/mutation_check.mjs` — 8/8 mutants caught;
- `cd interop/go && go run . ../../vectors/vectors.json` — 14/14;
- `cd interop/rust && cargo run --release -- ../../vectors/vectors.json` — 14/14.

## 0.1 — 2026-12-07

First working prototype: three envelopes over EIP-712, canonical-JSON caveats, the
did:pkh identity rules, the validation order, six interop vectors, the reference
Filecoin-Pay-style service with self-enforced budgets, and the demo with two approvals and
one refusal.
