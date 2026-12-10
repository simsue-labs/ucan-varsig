import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Wallet } from 'ethers';
import { describeDelegation, didPkh, digest, signDelegation, signInvocation } from '../src/ucan.js';
import { capabilityCovers, validateChain, validateInvocation } from '../src/verify.js';
import { createService } from '../service/server.js';
import { canonicalJSON } from '../src/canonical.js';

const owner = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const agent = new Wallet('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3bb23fbfb1a3b522');
const other = new Wallet('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3bb23fbfb1a3b523');
const NOW = 1_800_000_000;
const agentDid = didPkh(agent.address);
const chainId = 1;

function baseDelegation(overrides = {}) {
  return {
    iss: didPkh(owner.address),
    aud: agentDid,
    nbf: NOW,
    exp: NOW + 7 * 24 * 3600,
    nnc: 'delegation-1',
    att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5, currency: 'USDFC', payeeAllow: ['f01234'] } }],
    prf: [],
    ...overrides,
  };
}

test('canonical JSON is stable, keeps plain decimals and rejects exponent notation', () => {
  assert.equal(canonicalJSON({ b: 1, a: [2, { d: 'x', c: true }] }), '{"a":[2,{"c":true,"d":"x"}],"b":1}');
  assert.equal(canonicalJSON({ amount: 2.5 }), '{"amount":2.5}');
  assert.throws(() => canonicalJSON({ a: 1e-7 }));
});

test('a signed delegation recovers to its issuer', async () => {
  const env = await signDelegation(owner, baseDelegation());
  const { root } = validateChain([env], { now: NOW });
  assert.equal(root, didPkh(owner.address));
});

test('a tampered delegation is rejected', async () => {
  const env = await signDelegation(owner, baseDelegation());
  const tampered = { ...env, payload: { ...env.payload, att: [{ ...env.payload.att[0], nb: { maxAmount: 5000 } }] } };
  assert.throws(() => validateChain([tampered], { now: NOW }), /signature does not match/);
});

test('an expired delegation is rejected', async () => {
  const env = await signDelegation(owner, baseDelegation({ exp: NOW + 10 }));
  assert.throws(() => validateChain([env], { now: NOW + 100 }), /expired/);
});

test('a child cannot outlive or escalate its parent', async () => {
  const parent = await signDelegation(owner, baseDelegation());
  const longer = await signDelegation(agent, {
    iss: agentDid, aud: didPkh(other.address), nbf: NOW, exp: NOW + 30 * 24 * 3600,
    nnc: 'child-long', att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } }],
    prf: [digest(parent)],
  });
  assert.throws(() => validateChain([parent, longer], { now: NOW }), /outlives/);

  const escalated = await signDelegation(agent, {
    iss: agentDid, aud: didPkh(other.address), nbf: NOW, exp: NOW + 3600,
    nnc: 'child-big', att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1000 } }],
    prf: [digest(parent)],
  });
  assert.throws(() => validateChain([parent, escalated], { now: NOW }), /escalated capability/);
});

test('a child delegation that does not name its parent is rejected', async () => {
  const parent = await signDelegation(owner, baseDelegation());
  const orphan = await signDelegation(agent, {
    iss: agentDid, aud: didPkh(other.address), nbf: NOW, exp: NOW + 3600,
    nnc: 'orphan', att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } }],
    prf: ['0x' + '11'.repeat(32)],
  });
  assert.throws(() => validateChain([parent, orphan], { now: NOW }), /does not name its parent proof/);
});

test('capability coverage respects wildcards and caveat bounds', () => {
  const parent = { with: 'filecoinpay/*', can: 'filecoinpay/*', nb: { maxAmount: 10, payeeAllow: ['a', 'b'] } };
  assert.ok(capabilityCovers(parent, { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5, payeeAllow: ['a'] } }));
  assert.ok(!capabilityCovers(parent, { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 11 } }));
  assert.ok(!capabilityCovers(parent, { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5, payeeAllow: ['c'] } }));
  assert.ok(!capabilityCovers(parent, { with: 'wallet/drain', can: 'filecoinpay/spend', nb: {} }));
});

test('an invocation addressed to another service is rejected', async () => {
  const parent = await signDelegation(owner, baseDelegation());
  const service = createService({ privateKey: '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6' });
  const inv = await signInvocation(agent, {
    aud: didPkh(other.address), exp: NOW + 60, nnc: 'inv-1',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } },
    args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(parent)],
  });
  assert.throws(() => validateInvocation(inv, [parent], { audience: service.serviceDid, now: NOW }), /different service/);
});

test('the service enforces the cumulative delegated limit and signs receipts', async () => {
  const service = createService({ privateKey: '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6', clock: () => NOW });
  const parent = await signDelegation(owner, baseDelegation());
  const inv = await signInvocation(agent, {
    aud: service.serviceDid, exp: NOW + 60, nnc: 'inv-2',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5 } },
    args: { amount: 4, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(parent)],
  });
  const first = await service.invoke({ chain: [parent], invocation: inv });
  assert.equal(first.receipt.payload.status, 0);
  assert.equal(first.result.spentAfter, 4);

  const second = await signInvocation(agent, {
    aud: service.serviceDid, exp: NOW + 60, nnc: 'inv-3',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5 } },
    args: { amount: 2, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(parent)],
  });
  const out = await service.invoke({ chain: [parent], invocation: second });
  assert.equal(out.receipt.payload.status, 1);
  assert.equal(out.result.reason, 'delegated limit exceeded');
});

test('the wallet display matches the signed capability', async () => {
  const env = await signDelegation(owner, baseDelegation());
  const shown = describeDelegation(env.payload);
  assert.equal(shown.capabilities[0].can, 'filecoinpay/spend');
  assert.equal(shown.capabilities[0].caveats.maxAmount, 5);
});
