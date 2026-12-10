// Generates the WebAuthn interop vectors: one valid passkey assertion bound to
// a UCAN digest, and three that must be rejected. A verifier in another
// language can check itself against these without running this code.

import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TEST_KEY_JWK, clientDataJSON, signAssertion } from '../src/webauthn.js';

const here = dirname(fileURLToPath(import.meta.url));

// A stand-in for a real delegation digest. The binding is what is tested, so a
// fixed 32-byte value is enough and keeps the vector stable.
const DIGEST = '0x' + '11'.repeat(32);
const OTHER_DIGEST = '0x' + '22'.repeat(32);
const ORIGIN = 'https://app.example.com';
// 37 bytes of authenticator data: rpIdHash(32) || flags(1) || counter(4).
const AUTH_DATA = Buffer.concat([
  Buffer.from('abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789', 'hex'),
  Buffer.from([0x05]),
  Buffer.from([0x00, 0x00, 0x00, 0x07]),
]).toString('base64url');

const good = clientDataJSON({ digest: DIGEST, origin: ORIGIN });
const wrongChallenge = clientDataJSON({ digest: OTHER_DIGEST, origin: ORIGIN });
const wrongType = JSON.stringify({ type: 'webauthn.create', challenge: clientDataJSON({ digest: DIGEST, origin: ORIGIN }) && JSON.parse(good).challenge, origin: ORIGIN });

const vectors = [
  {
    name: 'webauthn:valid-assertion',
    expect: 'ok',
    digest: DIGEST,
    origin: ORIGIN,
    authenticatorData: AUTH_DATA,
    clientData: good,
    signature: signAssertion({ privateKeyJwk: TEST_KEY_JWK, authenticatorData: AUTH_DATA, clientData: good }),
  },
  {
    name: 'webauthn:challenge-is-another-delegation',
    expect: 'challenge does not match this delegation',
    digest: DIGEST,
    origin: ORIGIN,
    authenticatorData: AUTH_DATA,
    clientData: wrongChallenge,
    signature: signAssertion({ privateKeyJwk: TEST_KEY_JWK, authenticatorData: AUTH_DATA, clientData: wrongChallenge }),
  },
  {
    name: 'webauthn:wrong-ceremony',
    expect: 'unexpected ceremony webauthn.create',
    digest: DIGEST,
    origin: ORIGIN,
    authenticatorData: AUTH_DATA,
    clientData: wrongType,
    signature: signAssertion({ privateKeyJwk: TEST_KEY_JWK, authenticatorData: AUTH_DATA, clientData: wrongType }),
  },
  {
    name: 'webauthn:tampered-authenticator-data',
    expect: 'signature does not verify',
    digest: DIGEST,
    origin: ORIGIN,
    authenticatorData: AUTH_DATA,
    clientData: good,
    signature: signAssertion({
      privateKeyJwk: TEST_KEY_JWK,
      authenticatorData: AUTH_DATA,
      clientData: good,
    }).slice(0, -8) + 'AAAAAAAA',
  },
];

const out = {
  description:
    'WebAuthn (P-256) assertions bound to a UCAN digest. Signature input is authenticatorData || SHA-256(clientDataJSON), signed with ECDSA P-256 / SHA-256, DER-encoded. The challenge inside clientDataJSON must equal base64url(digest).',
  publicKeyJwk: { kty: TEST_KEY_JWK.kty, crv: TEST_KEY_JWK.crv, x: TEST_KEY_JWK.x, y: TEST_KEY_JWK.y },
  vectors,
};
mkdirSync(join(here), { recursive: true });
writeFileSync(join(here, 'webauthn.json'), JSON.stringify(out, null, 2) + '\n');
console.log(`wrote ${vectors.length} WebAuthn vectors`);
