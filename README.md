# varsig: EIP-712 typed data for UCAN delegations, invocations and receipts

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
npm test                  # 10 unit tests (signature, chain, attenuation, service)
npm run demo              # owner -> agent -> service, 3 payments, 3 attack cases
npm run vectors           # regenerate vectors/vectors.json
node vectors/check.js     # independent check of every vector
PORT=8787 npm run serve   # the reference service over HTTP
```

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

`vectors/vectors.json` holds ten vectors. Each carries `domain`, `types`,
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
| `receipt:valid` | accept the receipt the service returns |

`node vectors/check.js` re-derives all ten, and for a rejected vector it also
checks that the rejection reason matches the one the vector states, so a
divergence in *why* an implementation says no is caught, not just that it said no.

## Limits of this prototype

- WebAuthn/passkey signing (`varsig` with a P-256 key) is specified in
  `SPEC.md` but not implemented; only secp256k1 EIP-712 is implemented.
- The receipt is an attestation of what the service did; it is not yet a
  finalised part of the published UCAN Receipt spec, which is the part of the
  RFP that needs editorial work with the UCAN maintainers.
- The service is a reference, not a Filecoin Pay node: it models a USDFC spend
  limit with a local ledger, so the flow can be run and audited offline.
- No on-chain verification (out of scope in the RFP).

## Repository layout

```
src/canonical.js     canonical JSON for hashed payloads
src/types.js         EIP-712 domain and per-envelope type sets
src/ucan.js          signing, verification, digests, wallet view
src/verify.js        delegation chain, attenuation, invocation checks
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
