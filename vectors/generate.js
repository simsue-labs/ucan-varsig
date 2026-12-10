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
    signer: envelope.payload.iss,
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
push('delegation:escalated', escalated, { chain: 'rejected', reason: 'escalated capability', now: NOW });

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

// 6. The receipt the service returns for the good invocation.
const result = await service.invoke({ chain: [goodDelegation], invocation: goodInvocation });
push('receipt:valid', result.receipt, { receipt: 'accepted', now: NOW });

const out = {
  $comment:
    'UCAN/varsig EIP-712 interop vectors. Sign ' + 'domain + types + message with EIP-712 (eth_signTypedData_v4); ' +
    'digest is the 32-byte EIP-712 hash. messagePlain carries the UCAN payload, canonical carries the keccak input of the hashed parts.',
  generatedBy: 'ucan-eip712-varsig 0.1.0',
  domain: domain(1),
  now: NOW,
  vectors,
};
mkdirSync(join(here, '..', 'vectors'), { recursive: true });
const serialized = JSON.stringify(out, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2);
writeFileSync(join(here, '..', 'vectors', 'vectors.json'), serialized);
console.log('wrote', vectors.length, 'vectors');
