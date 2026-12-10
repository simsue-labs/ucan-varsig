# Receipt fields, for the UCAN Receipt specification

This is a proposal, not a standard. It describes the receipt this repository implements and
the test vectors behind it, so the Receipt editors can accept, reject or reshape it with
something concrete in front of them. Where a question is open, it says so instead of picking
an answer quietly.

Status: **draft, ready to open as an issue or pull request**. Nothing here has been sent
upstream yet; the repository carries the implementation and the vectors.

---

## Why a receipt is not a log line

An invocation says what an agent *asked* to do. A receipt says what a service *did*, and it
has to answer that with enough specificity that a third party can audit it without the
service's cooperation:

* **which** invocation it answers — not "an invocation by this agent";
* **what happened** — a settled outcome, not a status string that could mean three things;
* **what it cost and what ran out** — the amount and the running total on both sides, so a
  budget dispute is decided by the receipt rather than by the service's database;
* **until when** it may be cited — because evidence without an expiry cannot be aged out, and
  a receipt that outlives its delegation is evidence of something no longer true.

The shape below is one way to carry those four. It is EIP-712 encoded today because the
wallet is the bottleneck this work starts from; the *fields* are independent of the signature
envelope and would survive a move to another encoding.

---

## Fields

```
Receipt {
  string  iss;      // the service that answered
  string  aud;      // the invocation's issuer (the agent)
  bytes32 inv;      // EIP-712 digest of the invocation envelope this answers
  uint8   status;   // 0 = honoured, 1 = refused; no other value is a settled outcome
  bytes32 result;   // keccak256(canonicalJSON(outcome)) — see below
  uint64  exp;      // when this receipt stops being offered as evidence
}
```

### `inv` — the exact invocation

Not a nonce, not a timestamp: the digest of the signed invocation envelope. Two consequences
matter, and both are tested (`test/ucan.test.js`, `test/receipt-file.test.js`):

* a receipt cannot be repurposed for a similar invocation (same agent, same amount, different
  `nnc`) — the digest differs and the pin fails;
* a verifier holding the invocation can check the pin with one hash, without trusting the
  service's database or its ordering.

**Open question.** Should `inv` be the envelope digest (as here) or a digest of a
*normalised* invocation (fields in a canonical order, unsigned)? The envelope digest binds
the signature too, which makes the pin stronger but means a re-signed identical invocation
gets a different receipt. This implementation chose the envelope digest for strength.

### `status` — a settled outcome, not a progress report

`0` honoured, `1` refused. An asynchronous service (one that returns "accepted, will settle")
cannot issue a final receipt under this field, and that is deliberate: a receipt that may
still change is not evidence. A service with a two-phase flow should issue two receipts, the
first naming the second's eventual subject — or the field should grow a third value, which is
the open question below.

**Open question.** Does the specification want `pending`? The cost is that a `pending`
receipt proves only intent; the benefit is that asynchronous services get a receipt at all.

### `result` — a hash, with its preimage published

`keccak256(canonical JSON of the outcome object)`:

```json
{"amount":"2","currency":"USDFC","payee":"f01234","spentBefore":"2","spentAfter":"4","delegation":"0x…"}
```

Amounts are strings of integers in the asset's smallest unit (no floats, ever — a receipt is
a financial record). The service publishes the preimage with the receipt; the hash is what is
signed, so a service cannot quietly restate what happened, and a verifier can recompute it
from the published object.

**Open question.** Should the outcome object be specified field by field (as some issuers
will want) or left to the application (as here)? Specifying it makes receipts comparable
across services; leaving it makes the specification adoptable sooner. This proposal leaves it
application-defined but fixes the *encoding* rules, which is the part that has to agree.

### `exp` — evidence expires

The receipt must not outlive the delegation it rests on; the reference service sets `exp` to
the delegation's expiry, and `scripts/verify-receipt.js` refuses a receipt past it. A verifier
reading an old receipt should treat it as "this was true then", never as "this holds now".

---

## What a verifier must check

1. the signature over `Receipt` recovers to `iss`;
2. if the invocation is available, `inv` equals its digest;
3. `status` is a settled value and `exp` has not passed;
4. optionally, `result`'s preimage hashes to `result`.

Steps 1–3 are what the reference verifier does (`scripts/verify-receipt.js`), and the
interop vectors make them checkable in another language without this repository.

---

## Vectors

The fourteen EIP-712 vectors include `receipt:valid`, produced by the reference service for a
real invocation; the outcome object is included so a second implementation can recompute
`result`. The WebAuthn vectors cover the same envelope signed by a passkey.

What is **not** covered yet, and would be added before this is submitted as a proposal:

* a receipt for a refusal (`status: 1`) — the vector file now carries one (`receipt:refused`);
* a receipt whose `result` preimage is withheld (should a verifier still accept it?);
* a receipt that names an invocation that was itself replayed (the receipt should be the
  first one, `replayed: true`).

---

## Migration and compatibility

Nothing in the current service depends on fields this proposal removes, because it is the
first description of them. If the Receipt editors prefer different names (`inv` →
`invocation`, `status` → `outcome`), the rename is mechanical and the vectors regenerate. The
one choice worth defending is `inv` as a digest rather than a reference: a reference would let
the service decide later what it meant.

---

## What the implementation demonstrates

* `service/server.js` issues this receipt for every settled invocation, and one per refusal;
* `src/ucan.js::verifyReceipt` verifies it;
* `scripts/verify-receipt.js` does so from a file, with no service running;
* `test/receipt-file.test.js` proves tampering, mis-pinning and missing expiry are refused;
* the vectors let a Go or Rust implementation reach the same digest and the same decision
  (`interop/`).

Open questions above are the ones this repository cannot answer alone, which is exactly what
a proposal to the specification should bring.
