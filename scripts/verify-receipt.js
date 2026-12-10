#!/usr/bin/env node
// Verify a signed receipt with nothing but the file and a public key — no service, no
// network, no trust in the party that produced it.
//
//   node scripts/verify-receipt.js receipt.json
//   node scripts/verify-receipt.js receipt.json --invocation invocation.json
//   node scripts/verify-receipt.js --self-test
//
// A receipt is `{ payload, sig }` where payload is `{ iss, aud, inv, status, result, exp }`.
// Verification answers three questions, in order, and says which one failed:
//
//   1. is the signature the one `iss` claims? (EIP-712 over the Receipt struct)
//   2. does it name the invocation we think it answers? (passed with --invocation)
//   3. does it look like a final outcome? (status 0 honoured or 1 refused, and exp in the
//      future unless the caller says otherwise — a receipt with no expiry cannot be audited)
//
// It deliberately does not re-check the delegation chain: a receipt is evidence of what a
// service decided, and the chain is the service's input, not part of the record.

import { readFileSync } from 'node:fs';
import { digest, verifyReceipt } from '../src/ucan.js';

// 0 = the invocation was honoured, 1 = it was refused (SPEC §9).
const STATUS = { 0: 'paid', 1: 'refused' };

function fail(message) {
  console.error(`invalid: ${message}`);
  process.exit(1);
}

function verify(path, invocationPath, now = Math.floor(Date.now() / 1000)) {
  let envelope;
  try {
    envelope = JSON.parse(readFileSync(path, 'utf8'));
  } catch (err) {
    fail(`${path}: ${err.message}`);
  }
  const payload = envelope.payload;
  if (!payload) fail('no payload');

  try {
    verifyReceipt(envelope);
  } catch (err) {
    fail(err.message);
  }

  if (invocationPath) {
    const invocation = JSON.parse(readFileSync(invocationPath, 'utf8'));
    const want = digest(invocation);
    if (payload.inv !== want) {
      fail(`the receipt names ${payload.inv}, but that invocation is ${want}`);
    }
  }

  if (!(payload.status in STATUS)) fail(`status ${payload.status} is not a settled outcome`);
  if (typeof payload.exp !== 'number' || payload.exp <= 0) fail('no expiry');
  if (payload.exp <= now) fail(`expired at ${payload.exp} (now ${now})`);

  return {
    signer: payload.iss,
    status: STATUS[payload.status],
    invocation: payload.inv,
    result: digest(envelope),
    expires: payload.exp,
  };
}

const args = process.argv.slice(2);
if (args.includes('--self-test')) {
  // The self-test lives in the test suite (test/receipt-file.test.js) so it builds a real
  // receipt with the demo's service; here it only says where to find it.
  console.log('the tamper self-test runs in the suite: npm test -- receipt-file');
  process.exit(0);
}
if (!args.length || args[0].startsWith('-')) {
  console.log('usage: node scripts/verify-receipt.js <receipt.json> [--invocation <invocation.json>] [--now <unix>]');
  console.log('       node scripts/verify-receipt.js --self-test   (points at the test that does it)');
  process.exit(args.length ? 0 : 2);
}

const receiptPath = args[0];
const invIndex = args.indexOf('--invocation');
const nowIndex = args.indexOf('--now');
const ok = verify(
  receiptPath,
  invIndex >= 0 ? args[invIndex + 1] : null,
  nowIndex >= 0 ? Number(args[nowIndex + 1]) : Math.floor(Date.now() / 1000),
);
console.log(`valid receipt: ${ok.status} by ${ok.signer}`);
console.log(`  answers invocation ${ok.invocation}`);
console.log(`  receipt digest    ${ok.result}`);
console.log(`  expires           ${new Date(ok.expires * 1000).toISOString()}`);
