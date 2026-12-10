// WebAuthn (passkey) signatures for UCAN varsig.
//
// The property that matters: a passkey assertion is bound to one UCAN because
// the challenge inside clientDataJSON is that UCAN's digest.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  TEST_KEY_JWK,
  assertionDigest,
  checkAgainstDigest,
  clientDataJSON,
  digestToChallenge,
  signAssertion,
  verifyAssertion,
} from '../src/webauthn.js';

const DIGEST = '0x' + '11'.repeat(32);
const OTHER = '0x' + '22'.repeat(32);
const AUTH = Buffer.from('00'.repeat(37), 'hex').toString('base64url');

function assertion(digest = DIGEST, origin = 'https://app.example.com') {
  const clientData = clientDataJSON({ digest, origin });
  return {
    clientData,
    signature: signAssertion({ privateKeyJwk: TEST_KEY_JWK, authenticatorData: AUTH, clientData }),
  };
}

test('a valid assertion verifies and carries the digest as its challenge', () => {
  const { clientData, signature } = assertion();
  const result = verifyAssertion({ publicKeyJwk: TEST_KEY_JWK, authenticatorData: AUTH, clientData, signature });
  assert.equal(result.ok, true);
  assert.deepEqual(result.challenge, Buffer.from(DIGEST.slice(2), 'hex'));
});

test('a replay onto another delegation is refused', () => {
  const { clientData, signature } = assertion(DIGEST);
  const result = checkAgainstDigest({
    publicKeyJwk: TEST_KEY_JWK,
    authenticatorData: AUTH,
    clientData,
    signature,
    digest: OTHER,
  });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'challenge does not match this delegation');
});

test('the ceremony must be webauthn.get', () => {
  const clientData = JSON.stringify({ type: 'webauthn.create', challenge: digestToChallenge(DIGEST) });
  const signature = signAssertion({ privateKeyJwk: TEST_KEY_JWK, authenticatorData: AUTH, clientData });
  const result = verifyAssertion({ publicKeyJwk: TEST_KEY_JWK, authenticatorData: AUTH, clientData, signature });
  assert.equal(result.ok, false);
  assert.match(result.reason, /unexpected ceremony/);
});

test('a signature from another key is refused', () => {
  const { clientData, signature } = assertion();
  const otherKey = { ...TEST_KEY_JWK, x: TEST_KEY_JWK.x, y: TEST_KEY_JWK.y };
  const tampered = signature.slice(0, -6) + 'AAAAAA';
  const result = verifyAssertion({
    publicKeyJwk: otherKey,
    authenticatorData: AUTH,
    clientData,
    signature: tampered,
  });
  assert.equal(result.ok, false);
});

test('the assertion digest covers authenticator data and client data', () => {
  const { clientData } = assertion();
  const d1 = assertionDigest({ authenticatorData: AUTH, clientData });
  const d2 = assertionDigest({ authenticatorData: AUTH, clientData: clientData + ' ' });
  assert.notEqual(d1, d2);
});

test('a challenge that is not 32 bytes is refused', () => {
  const clientData = JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from('short').toString('base64url') });
  const signature = signAssertion({ privateKeyJwk: TEST_KEY_JWK, authenticatorData: AUTH, clientData });
  const result = verifyAssertion({ publicKeyJwk: TEST_KEY_JWK, authenticatorData: AUTH, clientData, signature });
  assert.equal(result.ok, false);
  assert.match(result.reason, /256-bit/);
});
