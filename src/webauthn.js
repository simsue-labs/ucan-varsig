// WebAuthn (passkey) signatures for UCAN varsig.
//
// The RFP asks for WebAuthn support in varsig. The hard part is not the curve,
// it is the binding: a WebAuthn assertion signs
// `authenticatorData || SHA-256(clientDataJSON)`, and the only thing tying that
// signature to a UCAN is the `challenge` field inside clientDataJSON. So the
// codec defines the challenge as the UCAN's EIP-712 digest, base64url-encoded
// the way a browser would carry it, and the verifier rebuilds the same digest
// from the envelope before accepting the assertion.
//
// Consequences that matter:
//  * a passkey signature cannot be replayed onto another delegation, because
//    the challenge is that delegation's digest;
//  * the origin is checked by the caller (a server knows its own origin), and
//    the codec refuses a clientDataJSON whose `type` is not "webauthn.get";
//  * the same envelope is therefore signable either by an EVM wallet (EIP-712)
//    or by a passkey, and both verify to the same digest.

import { createHash, createPrivateKey, createPublicKey, verify as cryptoVerify, sign as cryptoSign } from 'node:crypto';

export const CHALLENGE_BYTES = 32;

function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

export function digestToChallenge(digest) {
  const buf = Buffer.from(digest.replace(/^0x/, ''), 'hex');
  if (buf.length !== CHALLENGE_BYTES) {
    throw new Error(`a UCAN digest is ${CHALLENGE_BYTES} bytes, got ${buf.length}`);
  }
  return b64url(buf);
}

export function clientDataJSON({ digest, origin, crossOrigin = false }) {
  return JSON.stringify({
    type: 'webauthn.get',
    challenge: digestToChallenge(digest),
    origin,
    crossOrigin,
  });
}

export function signedBytes({ authenticatorData, clientData }) {
  const auth = Buffer.from(authenticatorData, 'base64url');
  const clientHash = createHash('sha256').update(clientData).digest();
  return Buffer.concat([auth, clientHash]);
}

export function assertionDigest({ authenticatorData, clientData }) {
  return '0x' + createHash('sha256').update(signedBytes({ authenticatorData, clientData })).digest('hex');
}

// A passkey assertion carries the credential's public key in COSE form; this
// codec takes the simpler JWK form so a verifier can construct it from a DID
// document or a registered credential without a CBOR dependency.
export function verifyAssertion({ publicKeyJwk, authenticatorData, clientData, signature }) {
  let parsed;
  try {
    parsed = JSON.parse(clientData);
  } catch {
    return { ok: false, reason: 'clientDataJSON is not JSON' };
  }
  if (parsed.type !== 'webauthn.get') {
    return { ok: false, reason: `unexpected ceremony ${parsed.type}` };
  }
  const challenge = Buffer.from(parsed.challenge, 'base64url');
  if (challenge.length !== CHALLENGE_BYTES) {
    return { ok: false, reason: 'challenge is not a 256-bit digest' };
  }
  const key = createPublicKey({ key: publicKeyJwk, format: 'jwk' });
  const data = signedBytes({ authenticatorData, clientData });
  const sig = Buffer.from(signature, 'base64url');
  const ok = cryptoVerify('sha256', data, { key, dsaEncoding: 'der' }, sig);
  return ok ? { ok: true, challenge } : { ok: false, reason: 'signature does not verify' };
}

// Test-only signer: the same shape a browser produces, used to generate the
// interop vectors. The private key here is a published test key (see
// TEST_KEY_JWK below) and is never used for anything else.
export function signAssertion({ privateKeyJwk, authenticatorData, clientData }) {
  const key = createPrivateKey({ key: privateKeyJwk, format: 'jwk' });
  const data = signedBytes({ authenticatorData, clientData });
  return cryptoSign('sha256', data, { key, dsaEncoding: 'der' }).toString('base64url');
}

export const TEST_KEY_JWK = {
  kty: 'EC',
  crv: 'P-256',
  x: 'OHp0Dy__57-Y_eZIvGJcXGXrpGv_al_BldYEDTu535A',
  y: 'KwTXixE32qFoj8kG1Ts2z6uxjpVUcUtPSy-wH2wA5gw',
  d: 'JYg_wCxt3L98ba8-KlbDwA-_IVREBrmKtprfHeO47vc',
};

export function checkAgainstDigest({ publicKeyJwk, authenticatorData, clientData, signature, digest }) {
  const result = verifyAssertion({ publicKeyJwk, authenticatorData, clientData, signature });
  if (!result.ok) return result;
  const expected = Buffer.from(digest.replace(/^0x/, ''), 'hex');
  if (!expected.equals(result.challenge)) {
    return { ok: false, reason: 'challenge does not match this delegation' };
  }
  return { ok: true };
}
