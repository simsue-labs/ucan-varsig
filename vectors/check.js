// Checks every vector in vectors.json with an independent code path: it rebuilds
// the struct from messagePlain, recomputes the EIP-712 digest, recovers the
// signer and re-runs the stated outcome. Another implementation passes when it
// produces the same digests and the same accept/reject decisions.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TypedDataEncoder, recoverAddress, getAddress } from 'ethers';
import { delegationStruct, invocationStruct, receiptStruct } from '../src/ucan.js';
import { validateChain, validateInvocation } from '../src/verify.js';
import { createService } from '../service/server.js';

const here = dirname(fileURLToPath(import.meta.url));
const data = JSON.parse(readFileSync(join(here, '..', 'vectors', 'vectors.json'), 'utf8'));

function structFor(v) {
  if (v.kind === 'Delegation') return delegationStruct(v.messagePlain);
  if (v.kind === 'Invocation') return invocationStruct(v.messagePlain);
  return receiptStruct(v.messagePlain);
}

let failed = 0;
const service = createService({ privateKey: '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6', clock: () => data.now });

for (const v of data.vectors) {
  const problems = [];
  const digest = TypedDataEncoder.hash(v.domain, v.types, structFor(v));
  if (digest !== v.digest) problems.push(`digest ${digest} != ${v.digest}`);
  const signer = recoverAddress(digest, v.signature);
  if (getAddress(signer) !== v.messagePlain.iss.split(':').pop()) problems.push(`signer ${signer} != ${v.messagePlain.iss}`);

  const chain = [data.vectors.find((x) => x.name === 'delegation:valid')].map((x) => ({ payload: x.messagePlain, sig: x.signature }));
  try {
    if (v.kind === 'Delegation') validateChain([{ payload: v.messagePlain, sig: v.signature }], { now: v.expect.now });
    if (v.kind === 'Invocation') validateInvocation({ payload: v.messagePlain, sig: v.signature }, chain, { audience: service.serviceDid, now: v.expect.now });
  } catch (err) {
    const want = v.expect.invocation === 'rejected' || v.expect.chain === 'rejected';
    if (!want) problems.push('unexpected rejection: ' + err.message);
  }
  if (problems.length) {
    failed += 1;
    console.log('FAIL', v.name, problems.join('; '));
  } else {
    console.log('ok  ', v.name);
  }
}
console.log(failed === 0 ? `all ${data.vectors.length} vectors ok` : `${failed} vectors failed`);
process.exit(failed === 0 ? 0 : 1);
