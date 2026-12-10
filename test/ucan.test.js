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

test('a delegation signed by a party the parent never authorised is rejected', async () => {
  // The child asks for less than the parent granted and names the parent as its
  // proof, so only the link check can catch it: the parent authorised `agent`,
  // and this child is issued by someone else.
  const parent = await signDelegation(owner, baseDelegation());
  const stranger = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690e');
  const child = await signDelegation(stranger, {
    iss: didPkh(stranger.address), aud: didPkh(other.address), nbf: NOW, exp: NOW + 3600,
    nnc: 'child-unlinked',
    att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1 } }],
    prf: [digest(parent)],
  });
  assert.throws(() => validateChain([parent, child], { now: NOW }), /not linked/);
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

// ---------------------------------------------------------------------------
// Replay: one authorisation, one charge
// ---------------------------------------------------------------------------

const SERVICE_KEY = '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6';

async function spendFixture(service, { nnc = 'inv-replay', amount = 4, exp = NOW + 60 } = {}) {
  const parent = await signDelegation(owner, baseDelegation());
  const inv = await signInvocation(agent, {
    aud: service.serviceDid, exp, nnc,
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5 } },
    args: { amount, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(parent)],
  });
  return { parent, inv };
}

test('the same signed invocation is charged once, however often it is sent', async () => {
  let now = NOW;
  const service = createService({ privateKey: SERVICE_KEY, clock: () => now });
  const { parent, inv } = await spendFixture(service);

  const first = await service.invoke({ chain: [parent], invocation: inv });
  assert.equal(first.receipt.payload.status, 0);
  assert.equal(first.result.spentAfter, 4);
  assert.equal(first.replayed, undefined);

  now += 5;   // a retry that arrives five seconds later
  const again = await service.invoke({ chain: [parent], invocation: inv });
  assert.equal(again.replayed, true);
  assert.equal(again.ok, true);
  assert.equal(again.result.spentAfter, 4, 'the ledger must not move on a retry');
  assert.equal(again.receipt.payload.inv, first.receipt.payload.inv, 'the same receipt comes back');
  assert.equal(service.receipts.length, 1, 'one authorisation, one receipt');
});

test('a different payload reusing an invocation nonce is refused', async () => {
  const service = createService({ privateKey: SERVICE_KEY, clock: () => NOW });
  const parent = await signDelegation(owner, baseDelegation());
  const mk = (amount) => signInvocation(agent, {
    aud: service.serviceDid, exp: NOW + 60, nnc: 'inv-shared',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5 } },
    args: { amount, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(parent)],
  });
  const first = await mk(1);
  await service.invoke({ chain: [parent], invocation: first });
  const second = await mk(2);   // properly signed, same nonce, different bytes
  await assert.rejects(
    () => service.invoke({ chain: [parent], invocation: second }),
    /nonce reused with a different payload/,
  );
  assert.equal(service.receipts.length, 1);
});

test('a rejected invocation replays the same rejection and never spends', async () => {
  const service = createService({ privateKey: SERVICE_KEY, clock: () => NOW });
  const { parent, inv } = await spendFixture(service, { amount: 9 });  // above maxAmount 5
  const first = await service.invoke({ chain: [parent], invocation: inv });
  assert.equal(first.receipt.payload.status, 1);
  const again = await service.invoke({ chain: [parent], invocation: inv });
  assert.equal(again.replayed, true);
  assert.equal(again.receipt.payload.status, 1);
  assert.equal(again.result.spentAfter, 0);
});

test('the replay window closes, and that is a stated cost, not an accident', async () => {
  let now = NOW;
  const service = createService({ privateKey: SERVICE_KEY, clock: () => now, replayTtl: 30 });
  const { parent, inv } = await spendFixture(service, { amount: 2 });
  await service.invoke({ chain: [parent], invocation: inv });
  now += 31;
  const late = await service.invoke({ chain: [parent], invocation: inv });
  // Past the window the digest is forgotten. An agent that waits longer than the
  // TTL to retry is treated as making a new payment; short TTLs therefore belong
  // to services that price idempotency themselves.
  assert.equal(late.replayed, undefined);
  assert.equal(late.result.spentAfter, 4, 'a retry after the window is a new charge');
});
