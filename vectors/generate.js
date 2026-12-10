// Generates the interop test-vector file. The point of the file is that another
// implementation (Rust, Go, another JS library) can check itself against these
// bytes without running this code: every vector carries the exact typed data,
// the digest that must be signed, and the expected verification outcome.

import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Wallet, TypedDataEncoder } from 'ethers';
import { DELEGATION_TYPES, INVOCATION_TYPES, RECEIPT_TYPES, domain } from '../src/types.js';
import { canonicalJSON } from '../src/canonical.js';
import { delegationStruct, invocationStruct, receiptStruct, didPkh, digest, signDelegation, signInvocation, signReceipt, describeDelegation } from '../src/ucan.js';
import { validateChain, validateInvocation } from '../src/verify.js';
import { createService } from '../service/server.js';

const here = dirname(fileURLToPath(import.meta.url));
const NOW = 1_800_000_000;

const owner = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const agent = new Wallet('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3bb23fbfb1a3b522');
const interloper = new Wallet('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3bb23fbfb1a3b524');

const vectors = [];

function push(name, envelope, expect, extra = {}) {
  const kind = envelope.payload.att ? 'Delegation' : envelope.payload.cap ? 'Invocation' : 'Receipt';
  const types = kind === 'Delegation' ? DELEGATION_TYPES : kind === 'Invocation' ? INVOCATION_TYPES : RECEIPT_TYPES;
  const struct =
    kind === 'Delegation' ? delegationStruct(envelope.payload) : kind === 'Invocation' ? invocationStruct(envelope.payload) : receiptStruct(envelope.payload);
  vectors.push({
    name,
    kind,
    domain: domain(1),
    types,
    message: struct,
    // uint64 values are carried as decimal strings so a JSON reader never loses
    // precision on the way to another language.
    messagePlain: JSON.parse(
      JSON.stringify(envelope.payload, (k, v) => (typeof v === 'bigint' ? v.toString() : v)),
    ),
    canonical: kind === 'Delegation'
      ? { att: envelope.payload.att.map((c) => canonicalJSON(c.nb ?? {})) }
      : kind === 'Invocation'
        ? { args: canonicalJSON(envelope.payload.args ?? {}), nb: canonicalJSON(envelope.payload.cap.nb ?? {}) }
        : {},
    signer: extra.actualSigner ?? envelope.payload.iss,
    signature: envelope.sig,
    digest: digest(envelope),
    expect,
    ...extra,
  });
}

// 1. A valid delegation, 7 days, 5 USDFC, one payee.
const goodDelegation = await signDelegation(owner, {
  aud: didPkh(agent.address),
  nbf: NOW,
  exp: NOW + 7 * 24 * 3600,
  nnc: 'vec-delegation-1',
  att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5, currency: 'USDFC', payeeAllow: ['f01234'] } }],
  prf: [],
});
push('delegation:valid', goodDelegation, { chain: 'accepted', now: NOW }, { walletView: describeDelegation(goodDelegation.payload) });

// 2. Same delegation, checked after it expired.
push('delegation:expired', goodDelegation, { chain: 'rejected', reason: 'expired', now: NOW + 8 * 24 * 3600 });

// 3. A child delegation that tries to widen the limit (must be rejected).
const escalated = await signDelegation(agent, {
  aud: didPkh(interloper.address),
  nbf: NOW,
  exp: NOW + 3600,
  nnc: 'vec-delegation-escalated',
  att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 500 } }],
  prf: [digest(goodDelegation)],
});
push('delegation:escalated', escalated, { chain: 'rejected', reason: 'escalated capability', now: NOW }, { chainNames: ['delegation:valid', 'delegation:escalated'] });

// 3b. A delegation whose exp equals the verification time (expiry is inclusive:
//     a delegation must be rejected at exp, not only after it).
const boundary = await signDelegation(owner, {
  aud: didPkh(agent.address),
  nbf: NOW - 60,
  exp: NOW,
  nnc: 'vec-delegation-expiry-boundary',
  att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } }],
  prf: [],
});
push('delegation:expiry-boundary', boundary, { chain: 'rejected', reason: 'expired', now: NOW });

// 3c. A delegation that is not valid yet.
const future = await signDelegation(owner, {
  aud: didPkh(agent.address),
  nbf: NOW + 3600,
  exp: NOW + 86400,
  nnc: 'vec-delegation-not-yet-valid',
  att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } }],
  prf: [],
});
push('delegation:not-yet-valid', future, { chain: 'rejected', reason: 'not valid before', now: NOW });

// 3d. An attenuated child delegation (narrower limit, shorter expiry) is a valid chain
//     link: an implementation that rejects every child delegation would fail this.
const attenuated = await signDelegation(agent, {
  aud: didPkh(interloper.address),
  nbf: NOW,
  exp: NOW + 3600,
  nnc: 'vec-delegation-attenuated',
  att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1, currency: 'USDFC', payeeAllow: ['f01234'] } }],
  prf: [digest(goodDelegation)],
});
push('delegation:attenuated', attenuated, { chain: 'accepted', now: NOW }, { chainNames: ['delegation:valid', 'delegation:attenuated'] });

// 4. A valid invocation against the good delegation.
const service = createService({ privateKey: '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6', clock: () => NOW });
const goodInvocation = await signInvocation(agent, {
  aud: service.serviceDid,
  exp: NOW + 600,
  nnc: 'vec-invocation-1',
  cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 2, currency: 'USDFC', payeeAllow: ['f01234'] } },
  args: { amount: 2, currency: 'USDFC', payee: 'f01234' },
  prf: [digest(goodDelegation)],
});
push('invocation:valid', goodInvocation, { invocation: 'accepted', now: NOW });

// 5. An invocation addressed to a different service.
const wrongAudience = await signInvocation(agent, {
  aud: didPkh(interloper.address),
  exp: NOW + 600,
  nnc: 'vec-invocation-wrong-aud',
  cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } },
  args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
  prf: [digest(goodDelegation)],
});
push('invocation:wrong-audience', wrongAudience, { invocation: 'rejected', reason: 'different service', now: NOW });

// 5b. An invocation whose exp equals the verification time.
const expiredInvocation = await signInvocation(agent, {
  aud: service.serviceDid,
  exp: NOW,
  nnc: 'vec-invocation-expired',
  cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1, currency: 'USDFC', payeeAllow: ['f01234'] } },
  args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
  prf: [digest(goodDelegation)],
});
push('invocation:expired', expiredInvocation, { invocation: 'rejected', reason: 'invocation expired', now: NOW });

// 5c. An invocation that claims to be issued by the agent but is signed by another
//     key. An implementation that only checks the fields would accept it.
const forged = await signInvocation(interloper, {
  iss: didPkh(agent.address), // claims to be the agent
  aud: service.serviceDid,
  exp: NOW + 600,
  nnc: 'vec-invocation-forged',
  cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1, currency: 'USDFC', payeeAllow: ['f01234'] } },
  args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
  prf: [digest(goodDelegation)],
});
push('invocation:wrong-signer', forged, { invocation: 'rejected', reason: 'signature does not match', now: NOW }, { actualSigner: didPkh(interloper.address) });

// 5d. An invocation that is not valid yet: its nbf is in the future, so a verifier that
//     only looks at exp would let a pre-signed permission be spent early.
const invFuture = await signInvocation(agent, {
  aud: service.serviceDid,
  nbf: NOW + 3600,
  exp: NOW + 7200,
  nnc: 'vec-invocation-not-yet-valid',
  cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1, currency: 'USDFC', payeeAllow: ['f01234'] } },
  args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
  prf: [digest(goodDelegation)],
});
push('invocation:not-yet-valid', invFuture, { invocation: 'rejected', reason: 'not valid before', now: NOW });

// 5e. An invocation that outlives the delegation it names: the receipt would stay valid
//     after the authority behind it has expired.
const invOutliving = await signInvocation(agent, {
  aud: service.serviceDid,
  exp: NOW + 8 * 24 * 3600,
  nnc: 'vec-invocation-outlives',
  cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1, currency: 'USDFC', payeeAllow: ['f01234'] } },
  args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
  prf: [digest(goodDelegation)],
});
push('invocation:outlives-delegation', invOutliving, { invocation: 'rejected', reason: 'outlives the delegation', now: NOW });

// 6. The receipt the service returns for the good invocation.
const result = await service.invoke({ chain: [goodDelegation], invocation: goodInvocation });
push('receipt:valid', result.receipt, { receipt: 'accepted', now: NOW });

// 6b. A refusal is also a receipt: status 0, the same fields, nothing paid. A receipt format
//     that can only record successes cannot be used to audit a service that refused you.
const overBudget = await signInvocation(agent, {
  aud: service.serviceDid,
  exp: NOW + 600,
  nnc: 'vec-invocation-over-budget',
  cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5, currency: 'USDFC', payeeAllow: ['f01234'] } },
  args: { amount: 4, currency: 'USDFC', payee: 'f01234' },
  prf: [digest(goodDelegation)],
});
const refused = await service.invoke({ chain: [goodDelegation], invocation: overBudget });
push('receipt:refused', refused.receipt, { receipt: 'accepted', now: NOW });

const out = {
  $comment:
    'UCAN/varsig EIP-712 interop vectors. Sign ' + 'domain + types + message with EIP-712 (eth_signTypedData_v4); ' +
    'digest is the 32-byte EIP-712 hash. messagePlain carries the UCAN payload, canonical carries the keccak input of the hashed parts.',
  generatedBy: 'ucan-eip712-varsig 0.1.0',
  domain: domain(1),
  now: NOW,
  // The audience an invocation must name to be accepted, so a verifier in another language
  // can reproduce the "different service" decision without knowing this repository's keys.
  audience: service.serviceDid,
  vectors,
};
mkdirSync(join(here, '..', 'vectors'), { recursive: true });
const serialized = JSON.stringify(out, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2);
writeFileSync(join(here, '..', 'vectors', 'vectors.json'), serialized);
console.log('wrote', vectors.length, 'vectors');
