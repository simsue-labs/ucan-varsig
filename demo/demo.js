// End-to-end reference flow required by RFP 3:
//
//   wallet owner --delegation--> AI agent --invocation--> Filecoin Pay service
//                                                        |
//                                              signed UCAN Receipt
//
// The owner grants: "spend up to 5 USDFC on filecoinpay/storage for 7 days,
// only for payee f01234". The agent then tries three payments: 2 USDFC (ok),
// 2.5 USDFC (ok), 1 USDFC (over the 5 USDFC total, rejected). Every answer is
// a signed receipt the owner can verify without trusting the service.

import { Wallet } from 'ethers';
import { canonicalJSON } from '../src/canonical.js';
import { describeDelegation, didPkh, digest, signDelegation, signInvocation, verifyReceipt } from '../src/ucan.js';
import { validateInvocation } from '../src/verify.js';
import { createService } from '../service/server.js';

const now = Math.floor(Date.now() / 1000);

const owner = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const agent = new Wallet('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3bb23fbfb1a3b522');
const service = createService({ privateKey: '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6' });

const agentDid = didPkh(agent.address);

const delegation = await signDelegation(owner, {
  aud: agentDid,
  exp: now + 7 * 24 * 3600,
  nbf: now,
  att: [{
    with: 'filecoinpay/storage',
    can: 'filecoinpay/spend',
    nb: { maxAmount: 5, currency: 'USDFC', payeeAllow: ['f01234'], expiresAt: now + 7 * 24 * 3600 },
  }],
  prf: [],
});

console.log('--- what the wallet shows before signing ---');
console.log(JSON.stringify(describeDelegation(delegation.payload), null, 2));

const chain = [delegation];

async function pay(amount, payee = 'f01234') {
  const invocation = await signInvocation(agent, {
    aud: service.serviceDid,
    exp: now + 600,
    cap: {
      with: 'filecoinpay/storage',
      can: 'filecoinpay/spend',
      nb: { maxAmount: amount, currency: 'USDFC', payeeAllow: [payee] },
    },
    args: { amount, currency: 'USDFC', payee, memo: `storage order ${amount} USDFC` },
    prf: [digest(delegation)],
  });
  // The agent verifies the chain itself before it spends: a delegated agent
  // should never discover an escalation only when the server rejects it.
  validateInvocation(invocation, chain, { audience: service.serviceDid, now });
  return service.invoke({ chain, invocation });
}

for (const [amount, note] of [[2, 'first order'], [2.5, 'second order'], [1, 'third order expected to be refused']]) {
  const out = await pay(amount);
  verifyReceipt(out.receipt);
  console.log(`\n${note}: ${amount} USDFC -> status=${out.receipt.payload.status} ${out.result.reason}`);
  console.log('  spent', out.result.spentBefore, '->', out.result.spentAfter, 'limit', out.result.delegatedLimit);
  console.log('  receipt', digest(out.receipt).slice(0, 18) + '…', 'signed by', out.receipt.payload.iss);
}

console.log('\n--- attack cases ---');
const cases = [
  ['no delegation (agent spends from its own key)', async () => {
    const inv = await signInvocation(agent, {
      aud: service.serviceDid, exp: now + 600,
      cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1, currency: 'USDFC' } },
      args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
      prf: [],
    });
    validateInvocation(inv, [], { audience: service.serviceDid, now });
  }],
  ['agent tries to raise its own limit (escalation)', async () => {
    const forged = await signDelegation(agent, {
      aud: agentDid, exp: now + 3600, nbf: now,
      att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1000 } }],
      prf: [digest(delegation)],
    });
    const inv = await signInvocation(agent, {
      aud: service.serviceDid, exp: now + 60,
      cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1000 } },
      args: { amount: 1000, currency: 'USDFC', payee: 'f01234' },
      prf: [digest(forged)],
    });
    validateInvocation(inv, [delegation, forged], { audience: service.serviceDid, now });
  }],
  ['payee outside the allowlist', async () => {
    const inv = await signInvocation(agent, {
      aud: service.serviceDid, exp: now + 60,
      cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1, payeeAllow: ['f99999'] } },
      args: { amount: 1, currency: 'USDFC', payee: 'f99999' },
      prf: [digest(delegation)],
    });
    validateInvocation(inv, [delegation], { audience: service.serviceDid, now });
  }],
];

for (const [name, fn] of cases) {
  try {
    await fn();
    console.log(`  ${name}: NOT REJECTED (bug)`);
  } catch (err) {
    console.log(`  ${name}: rejected - ${err.message}`);
  }
}
