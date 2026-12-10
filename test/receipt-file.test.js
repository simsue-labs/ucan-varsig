// The receipt as a file: can somebody who trusts nobody verify what the service said?
//
// The README promises "a signed receipt the owner can verify without trusting the service".
// These tests hold that promise to the file: a receipt written to disk verifies offline
// against nothing but its own bytes, a tampered one is refused, and a receipt is pinned to
// the invocation it answers rather than to "an" invocation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Wallet } from 'ethers';
import { didPkh, digest, signDelegation, signInvocation } from '../src/ucan.js';
import { createService } from '../service/server.js';

const owner = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const agent = new Wallet('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3bb23fbfb1a3b522');
const SERVICE_KEY = '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6';
const NOW = 1_800_000_000;
const NOW_ISO_ARGS = ['--now', String(NOW + 1)];

async function aReceipt() {
  const service = createService({ privateKey: SERVICE_KEY, clock: () => NOW });
  const parent = await signDelegation(owner, {
    aud: didPkh(agent.address),
    nbf: NOW,
    exp: NOW + 7 * 24 * 3600,
    nnc: 'receipt-file-delegation',
    att: [{ with: 'filecoinpay/storage', can: 'filecoinpay/spend',
            nb: { maxAmount: 5, currency: 'USDFC', payeeAllow: ['f01234'] } }],
    prf: [],
  });
  const inv = await signInvocation(agent, {
    aud: service.serviceDid,
    exp: NOW + 600,
    nnc: 'receipt-file-invocation',
    cap: { with: 'filecoinpay/storage', can: 'filecoinpay/spend', nb: { maxAmount: 5 } },
    args: { amount: 2, currency: 'USDFC', payee: 'f01234' },
    prf: [digest(parent)],
  });
  const out = await service.invoke({ chain: [parent], invocation: inv });
  return { receipt: out.receipt, invocation: inv };
}

function write(dir, name, value) {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value, null, 2));
  return path;
}

function runVerifier(args) {
  try {
    return { code: 0, stdout: execFileSync('node', ['scripts/verify-receipt.js', ...args], { encoding: 'utf8' }) };
  } catch (err) {
    return { code: err.status ?? 1, stdout: String(err.stdout || ''), stderr: String(err.stderr || '') };
  }
}

test('a receipt file verifies offline and names the invocation it answers', async () => {
  const { receipt, invocation } = await aReceipt();
  const dir = mkdtempSync(join(tmpdir(), 'ucan-receipt-'));
  const receiptPath = write(dir, 'receipt.json', receipt);
  const invPath = write(dir, 'invocation.json', invocation);

  const ok = runVerifier([receiptPath, '--invocation', invPath, ...NOW_ISO_ARGS]);
  assert.equal(ok.code, 0, ok.stderr || ok.stdout);
  const expected = receipt.payload.status === 1 ? 'paid' : 'refused';
  assert.match(ok.stdout, new RegExp(`valid receipt: ${expected}`));
  assert.match(ok.stdout, new RegExp(receipt.payload.inv));
});

test('a tampered receipt is refused, and says why', async () => {
  const { receipt } = await aReceipt();
  const dir = mkdtempSync(join(tmpdir(), 'ucan-receipt-'));
  const tampered = structuredClone(receipt);
  // flip one hex digit of the result hash: the signature no longer covers the payload
  tampered.payload.result = tampered.payload.result.replace(/[0-9a-f]$/, (c) => (c === '0' ? '1' : '0'));
  const badPath = write(dir, 'tampered.json', tampered);

  const bad = runVerifier([badPath, ...NOW_ISO_ARGS]);
  assert.equal(bad.code, 1, bad.stdout);
  assert.match(bad.stderr || bad.stdout, /receipt signature does not match/);
});

test('a receipt for another invocation is refused when the invocation is supplied', async () => {
  const { receipt } = await aReceipt();
  const dir = mkdtempSync(join(tmpdir(), 'ucan-receipt-'));
  const receiptPath = write(dir, 'receipt.json', receipt);
  const otherPath = write(dir, 'other-invocation.json', {
    payload: { ...JSON.parse(JSON.stringify(receipt.payload)), nnc: 'a-different-invocation' },
    sig: '0x' + '11'.repeat(65),
  });

  const bad = runVerifier([receiptPath, '--invocation', otherPath, ...NOW_ISO_ARGS]);
  assert.equal(bad.code, 1, bad.stdout);
  assert.match(bad.stderr || bad.stdout, /the receipt names/);
});

test('a receipt with no expiry cannot be audited and is refused', async () => {
  const { receipt } = await aReceipt();
  const dir = mkdtempSync(join(tmpdir(), 'ucan-receipt-'));
  const noExpiry = structuredClone(receipt);
  noExpiry.payload.exp = 0;
  const path = write(dir, 'no-expiry.json', noExpiry);
  const bad = runVerifier([path, ...NOW_ISO_ARGS]);
  assert.notEqual(bad.code, 0, 'a receipt with no expiry must not pass');
});
