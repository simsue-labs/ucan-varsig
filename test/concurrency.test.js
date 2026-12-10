// Two requests that arrive together must cost what one request costs.
//
// The service checks `seen` for a replayed authorisation, then `await`s the
// receipt signature, then writes `seen` and moves the ledger. Between the check
// and the write there is a suspension point, and anything that arrives in it sees
// the state as it was. These tests hold the service to what its README promises
// ("one authorisation, one charge") under concurrency, not only in sequence.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Wallet } from 'ethers';
import { didPkh, digest, signDelegation, signInvocation } from '../src/ucan.js';
import { createService } from '../service/server.js';

const owner = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const agent = new Wallet('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3bb23fbfb1a3b522');
const SERVICE_KEY = '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6';
const NOW = 1_800_000_000;

function delegation(maxAmount = 5) {
  return {
    iss: didPkh(owner.address),
    aud: didPkh(agent.address),
    nbf: NOW,
    exp: NOW + 7 * 24 * 3600,
    nnc: 'delegation-concurrent',
    att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend',
            nb: { maxAmount, currency: 'USDFC', payeeAllow: ['f01234'] } }],
    prf: [],
  };
}

async function invocation(service, parent, { nnc, amount }) {
  return signInvocation(agent, {
    aud: service.serviceDid, exp: NOW + 60, nnc,
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5 } },
    args: { amount, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(parent)],
  });
}

test('two copies of one authorisation arriving together draw one receipt', async () => {
  const service = createService({ privateKey: SERVICE_KEY, clock: () => NOW });
  const parent = await signDelegation(owner, delegation());
  const inv = await invocation(service, parent, { nnc: 'race-1', amount: 4 });

  const [a, b] = await Promise.all([
    service.invoke({ chain: [parent], invocation: inv }),
    service.invoke({ chain: [parent], invocation: inv }),
  ]);

  assert.equal(service.receipts.length, 1, 'one authorisation, one receipt');
  assert.equal(a.receipt.payload.inv, b.receipt.payload.inv, 'both callers get the same receipt');
  assert.equal(Math.max(a.result.spentAfter, b.result.spentAfter), 4, 'the ledger moves once');
  assert.equal([a, b].filter((r) => r.replayed).length, 1, 'exactly one call is the retry');
});

test('three copies arriving together still draw one receipt', async () => {
  const service = createService({ privateKey: SERVICE_KEY, clock: () => NOW });
  const parent = await signDelegation(owner, delegation());
  const inv = await invocation(service, parent, { nnc: 'race-2', amount: 2 });

  const answers = await Promise.all([
    service.invoke({ chain: [parent], invocation: inv }),
    service.invoke({ chain: [parent], invocation: inv }),
    service.invoke({ chain: [parent], invocation: inv }),
  ]);

  assert.equal(service.receipts.length, 1);
  assert.equal(answers.filter((r) => r.replayed).length, 2);
  assert.equal(Math.max(...answers.map((r) => r.result.spentAfter)), 2);
});

test('concurrent distinct invitations cannot overshoot the delegated limit', async () => {
  // Limit 5, four invitations of 2 each: sequentially only two can pass. If the
  // concurrent calls all read `spent` before any writes it, all four pass and the
  // delegation spends 8 of a 5 allowance.
  const service = createService({ privateKey: SERVICE_KEY, clock: () => NOW });
  const parent = await signDelegation(owner, delegation(5));
  const invs = await Promise.all([1, 2, 3, 4].map((i) =>
    invocation(service, parent, { nnc: `race-limit-${i}`, amount: 2 })));

  const answers = await Promise.all(invs.map((inv) =>
    service.invoke({ chain: [parent], invocation: inv })));

  const accepted = answers.filter((r) => r.receipt.payload.status === 0);
  const spent = Math.max(...answers.map((r) => r.result.spentAfter));
  assert.equal(accepted.length, 2, 'only two of four can fit inside the 5 allowance');
  assert.ok(spent <= 5, `the ledger must not pass the delegation (spent ${spent})`);
  assert.equal(service.receipts.length, 4, 'every request still gets an answer');
});
