# SPEC — UCAN/varsig over EIP-712

Version 1.0-rc1. This document says exactly what is signed, what a wallet shows,
and which conversions are normative. It exists so three implementations (JS,
Rust, Go) can agree byte for byte.

**Status.** Release candidate, frozen for interoperability: the type sets, the
canonical-JSON rules, the identifiers, the proof binding and the validation
order are normative and `vectors/vectors.json` holds fourteen vectors that pin
them. Implementations that pass all fourteen: `vectors/check.js` (ethers, the
reference), `interop/go` (go-ethereum) and `interop/rust` (k256), each in CI.
What keeps this at rc1 rather than 1.0: the UCAN maintainers have not reviewed
it yet, and §10 lists what is deliberately not specified. Changes from this
point are recorded in `docs/CHANGELOG.md`.

## 1. Domain

```
name              "UCAN/varsig"
version           "1"
chainId           the EVM chain the signer uses (1 in the vectors)
salt              keccak256("ucan-varsig-v1")
verifyingContract omitted
```

The salt is fixed so a signature can never be replayed into another EIP-712
application that happens to use a struct called `Capability`.

## 2. One primary type per envelope

EIP-712 signs a single struct. A UCAN payload that mixes delegation and
invocation would be ambiguous to both the encoder and the wallet, so the codec
defines three envelopes and never unions them:

```
Capability  { string with; string can; bytes32 nb }
Delegation  { string iss; string aud; uint64 exp; uint64 nbf; string nnc;
              Capability[] att; bytes32[] prf }
Invocation  { string iss; string aud; uint64 exp; string nnc;
              Capability cap; bytes32 args; bytes32[] prf }
Receipt     { string iss; string aud; bytes32 inv; uint8 status;
              bytes32 result; uint64 exp }
```

`chainId` is part of the domain, so a delegation signed for one chain does not
verify on another; the structure itself is chain agnostic.

## 3. Identifiers

`iss` and `aud` must be `did:pkh:eip155:<chainId>:<0x address>` (EIP-155
checksummed in the vectors). The issuer is never taken from a field the caller
supplies: it is recovered from the signature and compared to `iss`. Two
different textual forms of the same address are a mismatch, deliberately, so a
verifier cannot be tricked by casing.

## 4. Hashing the parts EIP-712 cannot carry

Two payload parts are policy, not identity, and are usually long: a
capability's caveats (`nb`) and an invocation's arguments (`args`). Both are
bound as `bytes32 = keccak256(canonicalJSON(value))`.

Canonical JSON, normative:

1. Object keys sorted by Unicode code point of the UTF-8 bytes.
2. No insignificant whitespace: `{"a":1,"b":[2,3]}`.
3. Strings NFC-normalised, escaped as JSON requires.
4. Numbers: integers as decimal digits without leading zeros; non-integers as
   plain decimal (`2.5`), never exponent notation (`2.5e0` is invalid). Floats
   that cannot be written without an exponent are invalid.
5. `null`, `true`, `false` as JSON.
6. Arrays keep their order.

The wallet shows the decoded caveats next to the capability, so what it renders
is the preimage of the hash it signs (see §7).

Two rules make this portable, and neither is obvious:

* **the digest is computed over `message`, not over `messagePlain`.** The
  vectors carry both: `message` is the EIP-712 struct (bytes32 fields already
  hashed) and is the hashing input; `messagePlain` is the UCAN payload and
  exists to describe the envelope and let a consumer rebuild `message`.
* **a `uint64` that does not survive JSON is carried as a decimal string.**
  Above 2^53 a JSON reader loses precision, so `messagePlain` writes every
  `uint64` as a string. A consumer that hashes `messagePlain` without converting
  computes a different digest for those expiries — a difference no test would
  ever catch, because 2^53 seconds is 285 million years.

## 5. Proofs

`prf` holds the EIP-712 digest of each parent delegation, not a CID of an
encoded blob. The digest is `hashStruct` over the parent's struct, which is the
same 32 bytes the parent's signature covers, so:

- a child names its parent exactly (`prf` contains `digest(parent)`);
- a verifier can check a chain of envelopes it was handed, without re-encoding
  anything;
- a receipt can name the invocation it answered (`Receipt.inv`), which makes
  "what did the agent do" answerable from receipts alone.

## 6. Validation order

A verifier that returns a boolean without saying why invites disagreement
between implementations. The reference order, which the tests assert:

1. Every envelope's signature recovers to its `iss`.
2. Every delegation is inside `[nbf, exp]` at the current time.
3. Chain links: `iss(child) == aud(parent)` and `digest(parent) ∈ prf(child)`.
4. Temporal attenuation: `exp(child) <= exp(parent)`, `nbf(child) >= nbf(parent)`.
5. Capability attenuation: every `att` entry of the child is covered by some
   entry of the parent (§8).
6. Invocation: `iss(inv) == aud(leaf)`, `aud(inv) == service did`,
   `prf(inv)` contains `digest(leaf)`, the invoked capability is covered by the
   leaf, and the invocation's own caveats are inside the leaf's.
7. Budgets: the service counts cumulative usage itself; a per-call cap is
   `min(invocation cap, delegated cap)`.

A failure at any step rejects the whole request; partial application is never
allowed (the service in this repository only debits the ledger on status 0).

### 6.1 Two layers: what a chain verifier proves, and what the service enforces

Steps 1–6 are about the *chain of authority*, and any verifier can check them offline from
the envelopes alone. Step 7 is different in kind: `maxAmount`, `payeeAllow` and `currency`
describe a spend, and a spend is a fact about the world the service is about to change, not
about the envelopes. So the split is:

| rule | checked by | visible to an offline verifier |
| --- | --- | --- |
| signatures, time windows, chain links, attenuation, invocation binding | any verifier (`validateInvocation`) | **yes** |
| `payeeAllow`, `currency`, per-call cap, cumulative budget | the service, at execution | **no** — the receipt records the decision |

This matters to a reader implementing from this document: an invocation that names a payee
outside the delegation's `payeeAllow` is a well-formed envelope that the *service* refuses
(`outside delegated scope`, status 1, receipt kept). A client that only runs
`validateInvocation` will not catch it, and should not expect to — the caveat is enforced
where the money moves. `service/server.js` is the reference for that layer, and
`test/delegation-scope.test.js` is where the refusal is pinned.

## 7. Wallet rendering

`describeDelegation()` returns the object a wallet should display:

```
title        "Delegate capability"
issuer, audience
notBefore, expires    ISO-8601 from the uint64 seconds
nonce
capabilities [{ can, with, caveats }]
proofs       [digest, ...]
```

The renderer runs off the same struct builder that signs, so a field that is
not displayed is a field that is not signed. That property is what makes the
"wallet friction" problem in the RFP solvable rather than merely documented.

## 8. Coverage (attenuation)

`covers(parent, child)` is true iff:

- `with`: equal, or `parent` ends with `*` and `child` starts with the prefix.
- `can`: same rule.
- every key of `child.nb` exists in `parent.nb` and satisfies:
  - `max*`/`limit*`: both numeric, `child <= parent`.
  - `*Allow`/`*Allowlist`: both arrays, `child ⊆ parent`.
  - `expiresAt`/`*At`/`until`: both numeric, `child <= parent`.
  - boolean: equal.
  - otherwise: canonical JSON equal.

Adding a caveat key the parent never granted is a rejection, not a narrowing:
the parent did not delegate authority over that dimension.

## 9. Receipt

The receipt is signed by the service and addressed to the invocation issuer:

- `inv`: digest of the invocation envelope (the exact one answered).
- `status`: 0 honoured, 1 refused (and nothing else is a settled outcome).
- `result`: keccak256(canonical JSON of the outcome object), which includes the
  amounts, the payee and the running total before and after.
- `exp`: when the receipt stops being offered as evidence.

An owner can therefore verify, without trusting the service's UI: this
invocation, for this amount, was answered with this outcome, and here is the
service's signature over both.

## 10. Not yet specified

- `varsig` with WebAuthn/P-256: the same structs, signed with
  `secp256r1` and asserted with an authenticator data blob. The pending question
  is where the authenticator data travels (in the envelope, outside the typed
  data) and how a verifier binds it to the digest.
- Multiple recipients, `fct` (facts), and `meta`: kept out of the signed struct
  in v0.1 because they are not needed for delegation authority, and adding them
  later changes the digest. A v1 would put `fct`/`meta` behind a
  `bytes32 fctHash` field in the same way `nb` is handled.
- The receipt fields above are the proposal; the published Receipt spec is the
  RFP's editorial work.

## WebAuthn signer

The codec treats a passkey as a second signer for the same envelope. The signed
value is the EIP-712 digest; the WebAuthn assertion carries it as the
`challenge` in `clientDataJSON`, and the assertion's signature covers
`authenticatorData || SHA-256(clientDataJSON)` with ECDSA P-256.

Verification order: parse clientDataJSON → require `type == "webauthn.get"` →
require a 32-byte challenge → verify the P-256 signature over the assertion
bytes → require the challenge equals the recomputed digest. A failure at any
step is a refusal with a reason, not a silent false.

Not covered: attestation (the codec verifies assertions, not registration), and
origin policy (the caller supplies the origin it expects).
