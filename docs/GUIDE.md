# A developer's walkthrough: from a wallet signature to an auditable receipt

This is the path a Filecoin Pay dApp takes, end to end, with the commands that produce each
step. Every command below runs offline except the ones marked HTTP, which talk to the
reference service on your machine. Nothing here needs a node, a wallet extension or a key you
do not already have in the demo.

The four steps are the four questions a dApp actually has: *how do I ask a wallet for a
delegation, how do I check it without trusting the agent, how do I enforce a budget, and how
do I show what happened?*

---

## 0. Get the repository running

```bash
npm install
npm test            # 37 tests
npm run demo        # the whole flow, 2 approvals and 1 refusal, plus 3 attack cases
```

The demo uses published test keys, so it is deterministic. Read its output once before
following the steps: it is the same flow this page takes apart.

---

## 1. Ask a wallet for a delegation

A delegation is one EIP-712 struct. The wallet signs `domain + types + message` with
`eth_signTypedData_v4`, and what it shows the user is the same struct, so the display cannot
drift from the bytes.

```js
import { Wallet } from 'ethers';
import { didPkh, signDelegation, describeDelegation } from 'ucan-eip712-varsig';

const owner = Wallet.createRandom();
const agent = Wallet.createRandom();

const delegation = await signDelegation(owner, {
  aud: didPkh(agent.address),          // who may spend
  nbf: now, exp: now + 7 * 24 * 3600,  // for how long
  nnc: 'app-delegation-1',
  att: [{
    with: 'filecoinpay/storage',
    can: 'filecoinpay/spend',
    nb: { maxAmount: 5, currency: 'USDFC', payeeAllow: ['f01234'] },  // the policy
  }],
  prf: [],
});

console.log(describeDelegation(delegation.payload));
// "Allow up to 5 USDFC on filecoinpay/storage to f01234, until <date>"
```

Two things to notice, because they are where wallets usually lose meaning:

* the **policy is bound by hash** — `nb` is canonical JSON hashed to `bytes32` inside the
  signed struct, so the verifier checks the exact policy bytes rather than a summary;
* the **wallet view comes from the same builder** — `describeDelegation` reads the struct that
  was signed, not a separate description that could disagree with it.

For a passkey instead of an EVM key, the same envelope is signed by a WebAuthn assertion whose
`challenge` is the base64url of the envelope's digest (`src/webauthn.js`); the vectors include
four passkey cases, including the one where the challenge names another delegation.

---

## 2. Check the delegation chain without trusting the agent

The agent hands you its delegation (and any chain) plus an invocation. You verify; you never
take its word.

```js
import { validateInvocation } from 'ucan-eip712-varsig/verify';

const { leaf } = validateInvocation(invocation, [delegation], {
  audience: serviceDid,        // your own DID: an invocation for someone else is refused
  now: Math.floor(Date.now() / 1000),
});
```

`validateInvocation` throws with a specific reason rather than returning a boolean, and the
reasons are the ones the vectors pin: `delegation … expired at …`, `… not valid before …`,
`delegation escalated capability …`, `invocation is addressed to a different service`,
`invocation outlives the delegation it names`, `invocation caveats exceed the delegated
scope`. A boolean would tell you *that* it failed; this tells you *what* to fix, and a test can
assert the reason.

Two ordering rules that matter in production:

* check the **chain root-first** and never re-order it by expiry; a chain is a proof, not a set;
* check `exp` **and** `nbf` at the same instant — an invocation whose `nbf` is in the future is
  a pre-signed permission being spent early, which is exactly what a stolen signature looks
  like.

---

## 3. Enforce the budget yourself

The service never trusts the agent's accounting. It keeps one ledger per delegation digest,
reserves the spend **before** the first `await`, and settles afterwards:

```js
// service/server.js, simplified
const key = digest(leafEnvelope);                 // the delegation, as an idempotency key
const state = ledger.get(key) ?? { spent: 0, receipts: [] };
if (state.spent + amount > policy.maxAmount) return refuse('budget exhausted');
const receipt = signReceipt(serviceWallet, { iss: serviceDid, aud: agentDid, ... });
state.spent += amount;                            // reserve first, then sign
```

Three properties follow, and each has a test:

* **one authorisation, one charge** — a replay of the same signed invocation returns the same
  receipt with `replayed: true` and draws nothing (`test/concurrency.test.js` also covers two
  copies arriving together);
* **a nonce reused with a different payload is refused**, because a nonce is a promise about
  one action;
* **the budget is the delegation's**, not the agent's claim: a chain's limit is enforced by the
  party that is paid.

Run the HTTP form if you want to see it as a service:

```bash
PORT=8787 npm run serve
curl -s localhost:8787/health
# {"ok":true,"service":"did:pkh:...","receipts":0,"authorisations":0}
curl -s -X POST localhost:8787/invoke -d @body.json   # { "chain": [...], "invocation": {...} }
```

---

## 4. Show what happened: the receipt

Every settlement returns a signed `Receipt` naming the invocation it answered, so "what did the
agent do" is answerable from receipts alone — and a receipt can be checked by someone who
trusts nobody, including the service.

```bash
node scripts/verify-receipt.js receipt.json --invocation invocation.json
# valid receipt: paid by did:pkh:eip155:1:0x90F7…
#   answers invocation 0xe6d7b01d…
#   receipt digest    0x548dfc27…
#   expires           2027-01-15T09:00:00.000Z
```

It refuses a receipt whose signature does not cover its payload (change one hex digit of
`result`), one that names a different invocation, and one with no expiry — because a record
nobody can audit is not a record.

---

## What you can check against another implementation

Every rule above is pinned by a vector, and three implementations agree on them:

```bash
node vectors/check.js                                              # 14/14 in JS
node vectors/check-webauthn.js                                     # 4/4 passkey vectors
(cd interop/go && go run . ../../vectors/vectors.json)             # same digests, in Go
(cd interop/go && go run . ../../vectors/vectors.json --auth)      # same decisions and reasons
(cd interop/rust && cargo run --release -- ../../vectors/vectors.json --auth)
```

If your implementation disagrees with any of those, `docs/DIVERGENCES.md` lists the eight
places where honest implementations did disagree while this was built — start there, because
your disagreement is probably one of them.

---

## What this walkthrough does not cover

* **On-chain verification.** The RFP scopes it out; the codec's job is the signature the
  wallet produces, and nothing here reads a chain.
* **Key management.** The demo's keys are published test keys. A production signer is a
  wallet, a passkey or a KMS, and the format deliberately does not care which.
* **Off-chain compliance.** Who may hold a delegation is your product's decision, not the
  format's.
