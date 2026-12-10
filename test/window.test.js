// An invocation's own validity window, and where it may not reach.
//
// A delegation says "from nbf to exp"; an invocation names the range it asks for.
// Two things were missing from the verifier:
//   * an invocation whose `nbf` is in the future was spendable now, so a scheduled
//     (or stolen-ahead-of-time) authorisation could be consumed early;
//   * an invocation whose `exp` runs past its delegation was accepted, so a receipt
//     signed for it stayed meaningful after the authority behind it had expired.
// An invocation that starts *before* its delegation is deliberately allowed: its
// validity is the intersection of the two windows, so it cannot be used early.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Wallet } from 'ethers';
import { didPkh, digest, signDelegation, signInvocation } from '../src/ucan.js';
import { createService } from '../service/server.js';

const owner = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const agent = new Wallet('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3bb23fbfb1a3b522');
const SERVICE_KEY = '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6';
const NOW = 1_800_000_000;

function delegation(overrides = {}) {
  return {
    iss: didPkh(owner.address),
    aud: didPkh(agent.address),
    nbf: NOW,
    exp: NOW + 7 * 24 * 3600,
    nnc: 'delegation-window',
    att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend',
            nb: { maxAmount: 5, currency: 'USDFC', payeeAllow: ['f01234'] } }],
    prf: [],
    ...overrides,
  };
}

async function setup(service) {
  const parent = await signDelegation(owner, delegation());
  const mk = (opts) => signInvocation(agent, {
    aud: service.serviceDid,
    exp: NOW + 60,
    nnc: 'inv-window',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5 } },
    args: { amount: 4, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(parent)],
    ...opts,
  });
  return { parent, mk };
}

test('an invocation that is not valid yet is refused, and nothing is spent', async () => {
  const service = createService({ privateKey: SERVICE_KEY, clock: () => NOW });
  const { parent, mk } = await setup(service);
  const inv = await mk({ nbf: NOW + 3_600 });
  await assert.rejects(
    () => service.invoke({ chain: [parent], invocation: inv }),
    /not valid before/,
  );
  assert.equal(service.receipts.length, 0, 'a refused invocation gets no receipt');
});

test('an invocation that outlives its delegation is refused', async () => {
  const service = createService({ privateKey: SERVICE_KEY, clock: () => NOW });
  const parent = await signDelegation(owner, delegation({ exp: NOW + 120 }));
  const inv = await signInvocation(agent, {
    aud: service.serviceDid, exp: NOW + 3_600, nnc: 'inv-long',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5 } },
    args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(parent)],
  });
  await assert.rejects(
    () => service.invoke({ chain: [parent], invocation: inv }),
    /outlives the delegation/,
  );
  assert.equal(service.receipts.length, 0);
});

test('an invocation that starts before its delegation is accepted (the windows intersect)', async () => {
  const service = createService({ privateKey: SERVICE_KEY, clock: () => NOW });
  const parent = await signDelegation(owner, delegation({ nbf: NOW }));
  const inv = await signInvocation(agent, {
    aud: service.serviceDid, exp: NOW + 60, nnc: 'inv-early', nbf: NOW - 100,
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5 } },
    args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(parent)],
  });
  const out = await service.invoke({ chain: [parent], invocation: inv });
  assert.equal(out.receipt.payload.status, 0, 'the earlier start does not refuse the payment');
});
