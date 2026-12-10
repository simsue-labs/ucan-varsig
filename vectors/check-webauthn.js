// Checks the WebAuthn vectors without the generator: this is what another
// implementation is asked to reproduce.
//
//   node vectors/check-webauthn.js

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkAgainstDigest } from '../src/webauthn.js';

const here = dirname(fileURLToPath(import.meta.url));
const { publicKeyJwk, vectors } = JSON.parse(readFileSync(join(here, 'webauthn.json'), 'utf8'));

let pass = 0;
for (const v of vectors) {
  const result = checkAgainstDigest({
    publicKeyJwk,
    authenticatorData: v.authenticatorData,
    clientData: v.clientData,
    signature: v.signature,
    digest: v.digest,
  });
  const ok = v.expect === 'ok' ? result.ok === true : result.ok === false && result.reason === v.expect;
  if (ok) pass += 1;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${v.name}${result.ok ? '' : ` (${result.reason})`}`);
}
console.log(`\n${pass}/${vectors.length} WebAuthn vectors`);
process.exit(pass === vectors.length ? 0 : 1);
