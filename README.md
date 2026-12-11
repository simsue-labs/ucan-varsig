# varsig: EIP-712 typed data for UCAN delegations, invocations and receipts

**One line:** UCAN delegations, invocations and receipts as EIP-712 typed data, so a wallet can show what an AI agent is being allowed to spend — with thirteen interop vectors that JavaScript, Go and Rust all pass.

**60-second start** (Node 22): `npm install && npm test` → `39 tests`; then `node vectors/check.js` → `all 14 vectors ok`.

**Demo (90 seconds):** [docs/demo.mp4](docs/demo.mp4) — the reference flow and the offline verifier, framed from their real output (`scripts/demo_video.py`).

**Read next:** [SPEC.md](SPEC.md) (1.0-rc1) · [docs/GUIDE.md](docs/GUIDE.md) (wallet → verification → budget → receipt, with the commands) · [docs/DIVERGENCES.md](docs/DIVERGENCES.md) (what three implementations disagreed about, and how it was settled).

Status: working prototype, phase 0. Written against Filecoin Public Goods Funding RFP 3 ("Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents"). MIT.

A wallet owner should be able to give an AI agent a narrow, revocable permission
— "spend up to 5 USDFC on Filecoin Pay for 7 days, only for this payee" — and
then verify afterwards what the agent actually did. UCAN has the delegation
model for that, but a wallet cannot show a UCAN delegation as readable typed
data, and an agent action has no end-to-end record. This repository attacks the
two concrete pieces of that gap that can be demonstrated today:

1. **An EIP-712 (`varsig`) encoding of UCAN delegations, invocations and
   receipts**, so `eth_signTypedData_v4` signs exactly the bytes a UCAN verifier
   recomputes, and the wallet renders the capability, its limits and its expiry.
2. **An AI-agent reference flow** where the owner delegates to an agent, the
   agent invokes a Filecoin-Pay-style service, the service validates the
   delegation chain off-chain and enforces the delegated budget itself, and the
   service signs a UCAN Receipt that names the invocation it answered.

Everything here runs offline with fixed keys, so it is reproducible.

```
npm install
npm test                  # 39 tests (signature, chain, attenuation, service, concurrency, windows,
                          # receipt files, and the documents' own citations)
npm run demo              # owner -> agent -> service, 3 payments, 3 attack cases
npm run vectors           # regenerate vectors/vectors.json
node vectors/check.js     # independent check of every vector
(cd interop/go && go run . ../../vectors/vectors.json ../../vectors/webauthn.json)      # in Go
(cd interop/rust && cargo run --release -- ../../vectors/vectors.json ../../vectors/webauthn.json)  # in Rust
(cd interop/go && go run . ../../vectors/vectors.json --auth)     # same accept/reject decisions, in Go
(cd interop/rust && cargo run --release -- ../../vectors/vectors.json --auth)   # …and in Rust
node scripts/verify-receipt.js <receipt.json>             # offline receipt verification
PORT=8787 npm run serve   # the reference service over HTTP
```

## Two more implementations, in Go and Rust

The vectors are only a specification if another language can consume them. `interop/go/`
and `interop/rust/` share no code with the JavaScript reference or with each other: each
rebuilds the EIP-712 type strings from the file, recomputes every digest from the typed
data, and recovers the signer — go-ethereum's secp256k1 in Go, k256 in Rust. Both pass all
fourteen vectors, so the 32 bytes a wallet signs and the address that comes back are
properties of the format rather than of one library. Each also checks the passkey path
(`vectors/webauthn.json`): P-256 assertions verified with Go's standard library and with
p256, rejecting for the same stated reasons as the reference.

It deliberately stops at the boundary the vectors draw: digest and signer are portable
facts, while expiry, escalation, audience and replay are the verifier's decisions, and the
Go program prints the outcome each vector *requires* instead of pretending to re-implement
a verifier it does not have. Milestone 2 of the RFP extends this consumer to the
authorisation half; the digest half is here and runs in CI (`go-interop` and
`rust-interop` jobs).

```
cd interop/go && go run . ../../vectors/vectors.json
cd interop/rust && cargo run --release -- ../../vectors/vectors.json
```

The divergences found while making the three readers agree — the recovery byte, `uint8`,
JSON number precision, array hashing, domain field order and hex handling — are listed with
their resolutions in `docs/DIVERGENCES.md`; that list is itself a milestone 2 deliverable.

## Why EIP-712 and not another signature envelope

The wallet is the bottleneck. If a delegation is a CBOR blob signed with a raw
key, MetaMask cannot show what is being granted, and users will keep handing
agents a key or an unlimited approval instead. EIP-712 gives a typed, rendered
summary with a domain separator, and every EVM wallet and passkey-backed
signer already knows how to produce it. The cost is that EIP-712 can only sign
one primary struct and cannot carry arbitrary nested policy JSON — both are
solved here in ways that keep the bytes exact (see `SPEC.md`).

## What the signed structs look like

```
Delegation { string iss; string aud; uint64 exp; uint64 nbf; string nnc;
             Capability[] att; bytes32[] prf }
Capability { string with; string can; bytes32 nb }
Invocation { string iss; string aud; uint64 exp; string nnc;
             Capability cap; bytes32 args; bytes32[] prf }
Receipt    { string iss; string aud; bytes32 inv; uint8 status; bytes32 result; uint64 exp }
```

`nb` (the caveats) and invocation arguments are bound as `bytes32 =
keccak256(canonical JSON)`, so the wallet shows a short struct while the
verifier still checks the exact policy bytes. `prf` carries the EIP-712 digests
of parent delegations, which is what makes a chain checkable without shipping
the whole chain twice.

## What is enforced, and where

| Check | Where | Test |
| --- | --- | --- |
| Signature recovers to `iss` (`did:pkh:eip155:<chainId>:<address>`) | verifier | `a signed delegation recovers to its issuer` |
| Delegation expiry / not-before | verifier | `an expired delegation is rejected` |
| Child cannot outlive its parent | verifier | `a child cannot outlive or escalate its parent` |
| Child cannot widen a capability (resource, action, caveats) | verifier | same |
| A proof must name the parent by digest | verifier | `a child delegation that does not name its parent is rejected` |
| Invocation must be addressed to this service | service | `an invocation addressed to another service is rejected` |
| Invocation caveats must stay inside the delegation | verifier | `capability coverage respects wildcards and caveat bounds` |
| Cumulative spend limit across invocations | **service**, from the leaf delegation | `the service enforces the cumulative delegated limit and signs receipts` |
| Receipt binds one invocation and one result | service signs, owner verifies | `receipt:valid` vector |

The service keeps the running total itself. A delegation that says "up to 5"
is only a limit if somebody other than the agent counts, so the counter lives
with the party that is paid.

## Capability and caveat conventions

`with` and `can` are strings; a trailing `*` is a prefix match
(`filecoinpay/*` covers `filecoinpay/spend`). Caveat keys are conventions, so a
new capability does not need a new verifier:

- `max*` / `limit*`: numeric upper bound, the child may only go lower.
- `*Allow` / `*Allowlist`: set, the child may only narrow it.
- `expiresAt` / `*At` / `until`: deadline, the child may only shorten it.
- anything else: must match the parent exactly; adding a key the parent never
  granted is a rejection (that is an escalation, not a narrowing).

## Test vectors

`vectors/vectors.json` holds fourteen vectors (well past the twelve milestone 1 asks for, including both a settled and a refused receipt). Each carries `domain`, `types`,
`message` (the EIP-712 struct), `digest`, `signature`, the signer and the
expected outcome, so a Rust or Go implementation can check itself without
running this code.

| Vector | What an implementation must do |
| --- | --- |
| `delegation:valid` | accept, and show the wallet view in `walletView` |
| `delegation:expired` | reject (`expired`) at a time past `exp` |
| `delegation:expiry-boundary` | reject at `exp` itself: expiry is inclusive |
| `delegation:not-yet-valid` | reject (`not valid before`) when `nbf` is in the future |
| `delegation:escalated` | reject a child that widens the parent's limit |
| `invocation:valid` | accept against the valid delegation |
| `invocation:wrong-audience` | reject an invocation addressed to another service |
| `invocation:expired` | reject at `exp` |
| `invocation:wrong-signer` | reject when `iss` claims one key but the signature recovers to another |
| `invocation:not-yet-valid` | reject (`not valid before`) when the invocation's own `nbf` is in the future |
| `invocation:outlives-delegation` | reject an invocation whose `exp` is later than its delegation's |
| `delegation:attenuated` | accept a two-link chain whose child is narrower and shorter than its parent (`chainNames`) |
| `receipt:valid` | accept the receipt the service returns |

`node vectors/check.js` re-derives all ten, and for a rejected vector it also
checks that the rejection reason matches the one the vector states, so a
divergence in *why* an implementation says no is caught, not just that it said no.

## A receipt you can verify without the service

`npm run demo` ends with a signed receipt for every invocation. A receipt is a file, and a
file can be checked by someone who trusts nobody: `scripts/verify-receipt.js` reads it,
verifies the EIP-712 signature against the issuer it names, optionally pins it to the
invocation it answers, and refuses one that has settled to no outcome or has no expiry.

```
node scripts/verify-receipt.js receipt.json --invocation invocation.json
# valid receipt: paid by did:pkh:eip155:1:0x90F7…
#   answers invocation 0xe6d7b01d…
#   expires 2027-01-15T09:00:00.000Z
```

The tampering test is in `test/receipt-file.test.js`: flip one hex digit of `result` and the
verifier refuses it, because the signature covers the payload it would be lying about.

## Replay: one authorisation, one charge

An agent retries. A network duplicates. Neither may turn one signed invocation
into two payments, so the service keys an authorisation by its EIP-712 digest:

- the same signed invocation sent again returns **the same receipt**, with
  `replayed: true`, and the ledger does not move;
- a *different* payload that reuses an invocation nonce is refused
  (`nonce reused with a different payload`) rather than guessed at;
- a rejected invocation replays its rejection and never spends;
- the guard's window is `replayTtl` (default one hour). Past it the digest is
  forgotten, and a retry is a new charge — a stated cost, not an accident, and
  the reason a service with a different retry policy should set its own TTL.

Four tests cover those four sentences (`test/ucan.test.js`), and one of them was
written because a mutant caught the suite missing the case.

### The invocation's own validity window

An invocation carries `nbf`/`exp` of its own, and the verifier used to check only the
far end. Two gaps closed (`src/verify.js`, `test/window.test.js`):

- an invocation whose `nbf` is in the future is now refused (`not valid before`), so a
  scheduled — or stolen-ahead-of-time — authorisation cannot be spent early;
- an invocation whose `exp` runs past its delegation's is refused (`outlives the
  delegation`), because the receipt signed for it would stay meaningful after the
  authority behind it expired.

An invocation that starts *before* its delegation is deliberately still accepted: its
validity is the intersection of the two windows, so it cannot be used early.

### Concurrent copies, and the race the guard had

Sequential retries were covered; two copies arriving *together* were not. The
guard read `seen`, then awaited the receipt signature, then wrote `seen` and moved
the ledger — and every call that arrived inside that suspension point saw the state
as it was. Measured on the previous version (`test/concurrency.test.js`, three
tests):

- two copies of one authorisation sent in the same tick drew **two receipts** and
  charged twice (`one authorisation, one charge` was false under concurrency);
- four distinct invocations of 2 against a delegated limit of 5 **all four passed**,
  spending 8 of a 5 allowance, because each read `spentAfter` before any wrote it.

The fix reserves the authorisation and the spend **before** the first `await`, and
rolls the reservation back if signing throws; a copy that arrives while the first
is still being signed waits on the first's promise and reports `replayed: true`.
The three tests now pass, and two mutants (reserve-after-await,
pending-copy-not-awaited) keep them honest.

## Mutation check

`node scripts/mutation_check.mjs` breaks one rule at a time and requires the
suite to notice: the caveat upper bound, the parent→child link, the proof link,
the replay guard, the concurrency reservation and the invocation window. Last run:
**8/8 caught** (on the 31-test suite). The first run caught 3/4 and exposed a real gap — nothing tested an
unlinked chain whose capability *was* covered — which is now `a delegation signed
by a party the parent never authorised is rejected`. The concurrency pair was
added after the tests were written, and both mutants are caught.


## Limits of this prototype

- WebAuthn/passkey signing is implemented for P-256 assertions, with four
  interop vectors (`vectors/webauthn.json`, `node vectors/check-webauthn.js`);
  what is not implemented is verifying an assertion on chain.
- The receipt is an attestation of what the service did; it is not yet a
  finalised part of the published UCAN Receipt spec, which is the part of the
  RFP that needs editorial work with the UCAN maintainers.
- The service is a reference, not a Filecoin Pay node: it models a USDFC spend
  limit with a local ledger, so the flow can be run and audited offline.
- No on-chain verification (out of scope in the RFP).
- Replay protection is per service process. Two replicas behind a load balancer
  need the digest set in shared storage; the reference keeps it in memory and
  says so.

## Repository layout

```
src/canonical.js     canonical JSON for hashed payloads
src/types.js         EIP-712 domain and per-envelope type sets
src/ucan.js          signing, verification, digests, wallet view
src/verify.js        delegation chain, attenuation, invocation checks
scripts/mutation_check.mjs  breaks one rule at a time; the suite must notice
service/server.js    reference Filecoin-Pay-style service + receipts
service/cli.js       HTTP wrapper
demo/demo.js         the reference AI-agent flow
vectors/             interop vectors and their independent check
test/                node:test suite
SPEC.md              the codec: what is hashed, what a wallet shows, edge cases
```

## WebAuthn (passkey) signatures

A UCAN can be signed by a passkey instead of an EVM wallet. The binding is the
part that matters: a WebAuthn assertion signs `authenticatorData || SHA-256(clientDataJSON)`,
and the only thing that ties it to a particular UCAN is the `challenge` field
inside `clientDataJSON`. The codec sets that challenge to the UCAN's EIP-712
digest, so

* the same envelope verifies to the same digest whether a wallet or a passkey
  signed it;
* a captured assertion cannot be replayed onto another delegation, because the
  digest changes and the challenge no longer matches;
* the ceremony must be `webauthn.get`, and the verifier checks the origin the
  caller expects.

```js
import { clientDataJSON, signAssertion, checkAgainstDigest } from './src/webauthn.js';
const clientData = clientDataJSON({ digest, origin: 'https://app.example.com' });
const signature = signAssertion({ privateKeyJwk, authenticatorData, clientData });
checkAgainstDigest({ publicKeyJwk, authenticatorData, clientData, signature, digest }); // { ok: true }
```

Interop vectors: `vectors/webauthn.json` (4 vectors: one valid, one replay onto
another delegation, one wrong ceremony, one tampered signature).
`node vectors/check-webauthn.js` reproduces 4/4.
