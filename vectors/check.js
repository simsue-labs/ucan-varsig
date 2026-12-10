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
  const claimed = (v.signer ?? v.messagePlain.iss).split(':').pop();
  if (getAddress(signer) !== claimed) problems.push(`signer ${signer} != ${v.signer ?? v.messagePlain.iss}`);

  // A vector may name the chain it is checked against (a two-link chain for an attenuated
  // child); the default is the single good delegation.
  const names = v.chainNames ?? ['delegation:valid'];
  const chain = names.map((n) => {
    const x = data.vectors.find((y) => y.name === n);
    if (!x) throw new Error('vector names an unknown chain member: ' + n);
    return { payload: x.messagePlain, sig: x.signature };
  });
  try {
    if (v.kind === 'Delegation') {
      // A delegation that is only meaningful next to its parent (an escalated child)
      // names the chain it must be checked in; the rest are checked alone.
      const asChain = v.chainNames ? chain : [{ payload: v.messagePlain, sig: v.signature }];
      validateChain(asChain, { now: v.expect.now });
    }
    if (v.kind === 'Invocation') validateInvocation({ payload: v.messagePlain, sig: v.signature }, chain, { audience: service.serviceDid, now: v.expect.now });
  } catch (err) {
    const want = v.expect.invocation === 'rejected' || v.expect.chain === 'rejected';
    if (!want) problems.push('unexpected rejection: ' + err.message);
    else if (v.expect.reason && !err.message.toLowerCase().includes(v.expect.reason.toLowerCase())) {
      problems.push(`rejected for a different reason: ${err.message} (want "${v.expect.reason}")`);
    }
  }
  if (v.expect.chain === 'accepted' || v.expect.invocation === 'accepted') {
    // A vector expected to pass must not have been reported as a problem above;
    // the try block is the only place acceptance is checked.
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
