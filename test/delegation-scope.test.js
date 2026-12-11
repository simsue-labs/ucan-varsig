// The payee allowlist is a rule of the layer that moves money, not of the layer that
// reads envelopes. SPEC §6.1 states the split; this test is where it is pinned, because
// the failure mode is silent: an invocation naming a payee the delegation never allowed
// is a perfectly well-formed envelope, so an offline verifier accepts it and anyone who
// assumed the verifier covered the caveat ships a service that pays the wrong payee.
//
// The service must (a) refuse it, (b) still issue a receipt that says so, and (c) not
// debit the budget — a refusal that quietly spends is worse than an acceptance.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Wallet } from 'ethers';
import { didPkh, digest, signDelegation, signInvocation } from '../src/ucan.js';
import { validateInvocation } from '../src/verify.js';
import { createService } from '../service/server.js';

const owner = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const agent = new Wallet('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3bb23fbfb1a3b522');
const NOW = Math.floor(Date.now() / 1000);

const service = createService({ privateKey: '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6' });

async function delegation(overrides = {}) {
  return signDelegation(owner, {
    aud: didPkh(agent.address),
    exp: NOW + 7 * 24 * 3600,
    nbf: NOW,
    nnc: 'delegation-scope',
    att: [{
      with: 'filecoinpay/storage',
      can: 'filecoinpay/spend',
      nb: { maxAmount: 5, currency: 'USDFC', payeeAllow: ['f01234'] },
    }],
    prf: [],
    ...overrides,
  });
}

async function invoke(chain, { amount = 1, payee = 'f01234', currency = 'USDFC' } = {}) {
  const display = await delegation();
  const invocation = await signInvocation(agent, {
    aud: service.serviceDid,
    exp: NOW + 600,
    nbf: NOW,
    nnc: `inv-${payee}-${amount}`,
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: amount } },
    args: { amount, currency, payee },
    prf: [digest(display)],
  });
  return { out: await service.invoke({ chain, invocation }), invocation };
}

test('a payee outside the allowlist is well-formed and still refused by the service', async () => {
  const leaf = await delegation();
  const chain = [leaf];
  const invocation = await signInvocation(agent, {
    aud: service.serviceDid,
    exp: NOW + 600,
    nbf: NOW,
    nnc: 'inv-outside',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } },
    args: { amount: 1, currency: 'USDFC', payee: 'f99999' },
    prf: [digest(leaf)],
  });

  // The envelope is valid: this is exactly why the service-layer rule has to exist.
  assert.doesNotThrow(() => validateInvocation(invocation, chain, { audience: service.serviceDid, now: NOW }));

  const out = await service.invoke({ chain, invocation });
  assert.equal(out.receipt.payload.status, 1, 'status 1 is a refusal');
  assert.equal(out.result.reason, 'outside delegated scope');
  assert.equal(out.result.spentBefore, 0);
  assert.equal(out.result.spentAfter, 0, 'a refusal must not debit the budget');

  // A receipt for a refusal still exists, so the owner can audit the attempt.
  assert.ok(out.receipt.payload.result || out.receipt.payload.status === 1);
});

test('the same invocation with the allowed payee is paid, and the refusal costs nothing', async () => {
  const leaf = await delegation();
  const chain = [leaf];
  const bad = await signInvocation(agent, {
    aud: service.serviceDid, exp: NOW + 600, nbf: NOW, nnc: 'inv-bad',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } },
    args: { amount: 1, currency: 'USDFC', payee: 'f99999' },
    prf: [digest(leaf)],
  });
  const refused = await service.invoke({ chain, invocation: bad });
  assert.equal(refused.result.spentAfter, 0);

  const good = await signInvocation(agent, {
    aud: service.serviceDid, exp: NOW + 600, nbf: NOW, nnc: 'inv-good',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } },
    args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(leaf)],
  });
  const paid = await service.invoke({ chain, invocation: good });
  assert.equal(paid.receipt.payload.status, 0);
  assert.equal(paid.result.spentAfter, 1, 'only the paid order moves the budget');
});

test('the currency caveat is enforced in the same layer', async () => {
  const leaf = await delegation();
  const invocation = await signInvocation(agent, {
    aud: service.serviceDid, exp: NOW + 600, nbf: NOW, nnc: 'inv-currency',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } },
    args: { amount: 1, currency: 'USDT', payee: 'f01234' },
    prf: [digest(leaf)],
  });
  const out = await service.invoke({ chain: [leaf], invocation });
  assert.equal(out.receipt.payload.status, 1);
  assert.equal(out.result.reason, 'outside delegated scope');
});
