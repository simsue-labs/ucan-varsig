// EIP-712 type definitions for the UCAN varsig codec.
//
// The point of the codec is that a wallet can show a UCAN delegation as
// readable typed data (EIP-712) while the bytes that are signed are exactly
// the delegation that the UCAN verifier recomputes. Every dynamic part of a
// delegation that would not render well in a wallet ("nb" caveats, invocation
// arguments) is bound by hash (bytes32) so the signed struct stays short and
// the policy bytes stay exact.

import { id } from 'ethers';

export const DOMAIN_NAME = 'UCAN/varsig';
export const DOMAIN_VERSION = '1';
// A fixed salt keeps these signatures from ever colliding with another EIP-712
// application that happens to reuse a struct name.
export const DOMAIN_SALT = id('ucan-varsig-v1');

const Capability = [
  { name: 'with', type: 'string' },
  { name: 'can', type: 'string' },
  { name: 'nb', type: 'bytes32' },
];

// One primary type per envelope: EIP-712 signs a single struct, so the codec
// does too. A wallet therefore shows "Delegate capability" or "Invoke
// capability", never an ambiguous union.
export const DELEGATION_TYPES = {
  Capability,
  Delegation: [
    { name: 'iss', type: 'string' },
    { name: 'aud', type: 'string' },
    { name: 'exp', type: 'uint64' },
    { name: 'nbf', type: 'uint64' },
    { name: 'nnc', type: 'string' },
    { name: 'att', type: 'Capability[]' },
    { name: 'prf', type: 'bytes32[]' },
  ],
};

export const INVOCATION_TYPES = {
  Capability,
  Invocation: [
    { name: 'iss', type: 'string' },
    { name: 'aud', type: 'string' },
    { name: 'exp', type: 'uint64' },
    { name: 'nnc', type: 'string' },
    { name: 'cap', type: 'Capability' },
    { name: 'args', type: 'bytes32' },
    { name: 'prf', type: 'bytes32[]' },
  ],
};

export const RECEIPT_TYPES = {
  Receipt: [
    { name: 'iss', type: 'string' },
    { name: 'aud', type: 'string' },
    { name: 'inv', type: 'bytes32' },
    { name: 'status', type: 'uint8' },
    { name: 'result', type: 'bytes32' },
    { name: 'exp', type: 'uint64' },
  ],
};

export function domain(chainId = 1) {
  return {
    name: DOMAIN_NAME,
    version: DOMAIN_VERSION,
    chainId,
    salt: DOMAIN_SALT,
  };
}
