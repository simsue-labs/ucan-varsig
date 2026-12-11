// Capture the reference flow's real output for the demo clip.
//
// The clip must not contain a single number the repository cannot produce, so this
// script runs the same flow `demo/demo.js` runs (a 5 USDFC delegation, three orders,
// three attack cases), writes the receipts to disk, and then runs the shipped
// verifier on a good receipt and on a tampered one. Everything it prints is what the
// frames are drawn from.
//
//   node work/ucan_video/capture.mjs
//
// Leaves data/capture.json next to it.

import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = '/workspace/work/_f15_ucan';
const HERE = dirname(fileURLToPath(import.meta.url));
const DATA = join(HERE, 'data');
mkdirSync(DATA, { recursive: true });

const { Wallet } = await import(join(REPO, 'node_modules/ethers/lib.esm/index.js'));
const { describeDelegation, didPkh, digest, signDelegation, signInvocation } =
  await import(join(REPO, 'src/ucan.js'));
const { validateInvocation } = await import(join(REPO, 'src/verify.js'));
const { createService } = await import(join(REPO, 'service/server.js'));

const now = Math.floor(Date.now() / 1000);
const owner = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const agent = new Wallet('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3bb23fbfb1a3b522');
const service = createService({ privateKey: '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6' });

const delegation = await signDelegation(owner, {
  aud: didPkh(agent.address),
  exp: now + 7 * 24 * 3600,
  nbf: now,
  att: [{
    with: 'filecoinpay/storage',
    can: 'filecoinpay/spend',
    nb: { maxAmount: 5, currency: 'USDFC', payeeAllow: ['f01234'], expiresAt: now + 7 * 24 * 3600 },
  }],
  prf: [],
});

const chain = [delegation];
const orders = [];
let lastReceipt = null;

for (const amount of [2, 2.5, 1]) {
  const invocation = await signInvocation(agent, {
    aud: service.serviceDid,
    exp: now + 600,
    cap: {
      with: 'filecoinpay/storage',
      can: 'filecoinpay/spend',
      nb: { maxAmount: amount, currency: 'USDFC', payeeAllow: ['f01234'] },
    },
    args: { amount, currency: 'USDFC', payee: 'f01234', memo: `storage order ${amount} USDFC` },
    prf: [digest(delegation)],
  });
  validateInvocation(invocation, chain, { audience: service.serviceDid, now });
  const out = await service.invoke({ chain, invocation });
  orders.push({
    amount,
    status: out.receipt.payload.status,
    reason: out.result.reason,
    spentBefore: out.result.spentBefore,
    spentAfter: out.result.spentAfter,
    limit: out.result.delegatedLimit,
    receiptDigest: digest(out.receipt).slice(0, 18),
    issuer: out.receipt.payload.iss,
  });
  lastReceipt = out.receipt;
}

const attacks = [];
const attempts = [
  ['no delegation (the agent spends from its own key)', async () => {
    const inv = await signInvocation(agent, {
      aud: service.serviceDid, exp: now + 600,
      cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1, currency: 'USDFC' } },
      args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
      prf: [],
    });
    validateInvocation(inv, [], { audience: service.serviceDid, now });
  }],
  ['the agent raises its own limit (escalation)', async () => {
    const inv = await signInvocation(agent, {
      aud: service.serviceDid, exp: now + 600,
      cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 50, currency: 'USDFC' } },
      args: { amount: 1, currency: 'USDFC', payee: 'f01234' },
      prf: [digest(delegation)],
    });
    validateInvocation(inv, chain, { audience: service.serviceDid, now });
  }],
  ['a payee outside the allowlist (the service refuses it)', async () => {
    const inv = await signInvocation(agent, {
      aud: service.serviceDid, exp: now + 600,
      cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 1, currency: 'USDFC' } },
      args: { amount: 1, currency: 'USDFC', payee: 'f99999' },
      prf: [digest(delegation)],
    });
    // The envelope is valid — SPEC 6.1: the caveat is enforced where the money moves.
    validateInvocation(inv, chain, { audience: service.serviceDid, now });
    const out = await service.invoke({ chain, invocation: inv });
    if (out.receipt.payload.status !== 1) throw new Error('ACCEPTED — the service paid the wrong payee');
    throw new Error(`status=1 ${out.result.reason}`);
  }],
];
for (const [name, run] of attempts) {
  try {
    await run();
    attacks.push({ name, rejected: false, reason: 'ACCEPTED — this is a bug' });
  } catch (err) {
    attacks.push({ name, rejected: true, reason: err.message });
  }
}

// A good receipt, and the same receipt with one character changed in `result`.
const good = join(DATA, 'receipt.json');
writeFileSync(good, JSON.stringify(lastReceipt, null, 2));
const tampered = JSON.parse(JSON.stringify(lastReceipt));
// One field changed, signature left alone — the tamper a reviewer would try first.
tampered.payload.status = tampered.payload.status === 0 ? 1 : 0;
const bad = join(DATA, 'receipt-tampered.json');
writeFileSync(bad, JSON.stringify(tampered, null, 2));

function verify(path) {
  try {
    const out = execFileSync('node', [join(REPO, 'scripts/verify-receipt.js'), path],
      { cwd: REPO, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { ok: true, output: out.trim().split('\n').slice(-4).join('\n') };
  } catch (err) {
    return { ok: false, output: ((err.stderr || '') + (err.stdout || '')).trim().split('\n').slice(-4).join('\n') };
  }
}

const capture = {
  captured_at: new Date().toISOString(),
  delegation: describeDelegation(delegation.payload),
  delegation_digest: digest(delegation).slice(0, 18),
  orders,
  attacks,
  verify_good: verify(good),
  verify_tampered: verify(bad),
};
writeFileSync(join(DATA, 'capture.json'), JSON.stringify(capture, null, 2));
console.log(JSON.stringify({ orders: orders.length, attacks: attacks.length,
  good: capture.verify_good.ok, tampered: capture.verify_tampered.ok }, null, 1));
