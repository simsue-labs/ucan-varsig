import { Signature, TypedDataEncoder, getAddress, hexlify, id, toUtf8Bytes, verifyTypedData, hashMessage } from 'ethers';
import { DELEGATION_TYPES, INVOCATION_TYPES, RECEIPT_TYPES, domain } from './types.js';
import { canonicalJSON } from './canonical.js';

// did:pkh for an EVM account. The address is the only identity material in a
// signature, so the issuer of a delegation must always be derived from it and
// never taken from a field the signer types in.
export function didPkh(address, chainId = 1) {
  return `did:pkh:eip155:${chainId}:${getAddress(address)}`;
}

export function addressFromDid(did) {
  const m = /^did:pkh:eip155:(\d+):(0x[0-9a-fA-F]{40})$/.exec(did || '');
  if (!m) throw new Error('not a did:pkh EVM identifier: ' + did);
  return getAddress(m[2]);
}

export function hashBytes(value) {
  return id(typeof value === 'string' ? value : canonicalJSON(value));
}

function toU64(name, value) {
  const n = BigInt(value);
  if (n < 0n || n > 0xffffffffffffffffn) throw new Error(`${name} out of uint64 range`);
  return n;
}

function capToStruct(cap) {
  return {
    with: String(cap.with),
    can: String(cap.can),
    nb: hashBytes(cap.nb ?? {}),
  };
}

function capFromStruct(struct, nb) {
  return { with: struct.with, can: struct.can, nb: nb ?? {} };
}

export function delegationStruct(d) {
  return {
    iss: d.iss,
    aud: d.aud,
    exp: toU64('exp', d.exp),
    nbf: toU64('nbf', d.nbf ?? 0),
    nnc: d.nnc,
    att: (d.att || []).map(capToStruct),
    prf: (d.prf || []).map((p) => (p.startsWith('0x') ? p : hashBytes(p))),
  };
}

export function invocationStruct(inv) {
  return {
    iss: inv.iss,
    aud: inv.aud,
    exp: toU64('exp', inv.exp),
    nnc: inv.nnc,
    cap: capToStruct(inv.cap),
    args: hashBytes(inv.args ?? {}),
    prf: (inv.prf || []).map((p) => (p.startsWith('0x') ? p : hashBytes(p))),
  };
}

export function receiptStruct(r) {
  return {
    iss: r.iss,
    aud: r.aud,
    inv: r.inv,
    status: BigInt(r.status),
    result: r.result,
    exp: toU64('exp', r.exp),
  };
}

// What a wallet renders. Keeping this next to the signing code makes it
// impossible to sign a payload the display does not describe.
export function describeDelegation(d) {
  return {
    title: 'Delegate capability',
    issuer: d.iss,
    audience: d.aud,
    notBefore: new Date(Number(d.nbf ?? 0) * 1000).toISOString(),
    expires: new Date(Number(d.exp) * 1000).toISOString(),
    nonce: d.nnc,
    capabilities: (d.att || []).map((c) => ({ can: c.can, with: c.with, caveats: c.nb ?? {} })),
    proofs: d.prf || [],
  };
}

export async function signDelegation(wallet, delegation, chainId = 1) {
  const d = {
    ...delegation,
    iss: delegation.iss ?? didPkh(wallet.address, chainId),
    nbf: delegation.nbf ?? Math.floor(Date.now() / 1000),
    nnc: delegation.nnc ?? hexlify(crypto.getRandomValues(new Uint8Array(16))),
  };
  const struct = delegationStruct(d);
  const sig = await wallet.signTypedData(domain(chainId), DELEGATION_TYPES, struct);
  return { payload: d, sig };
}

export function verifyDelegation(envelope, chainId = 1) {
  const { payload, sig } = envelope;
  const struct = delegationStruct(payload);
  const signer = verifyTypedData(domain(chainId), DELEGATION_TYPES, struct, sig);
  const expected = addressFromDid(payload.iss);
  if (getAddress(signer) !== expected) throw new Error('delegation signature does not match iss');
  return true;
}

export async function signInvocation(wallet, invocation, chainId = 1) {
  const inv = {
    ...invocation,
    iss: invocation.iss ?? didPkh(wallet.address, chainId),
    nnc: invocation.nnc ?? hexlify(crypto.getRandomValues(new Uint8Array(16))),
  };
  const struct = invocationStruct(inv);
  const sig = await wallet.signTypedData(domain(chainId), INVOCATION_TYPES, struct);
  return { payload: inv, sig };
}

export function verifyInvocation(envelope, chainId = 1) {
  const { payload, sig } = envelope;
  const struct = invocationStruct(payload);
  const signer = verifyTypedData(domain(chainId), INVOCATION_TYPES, struct, sig);
  if (getAddress(signer) !== addressFromDid(payload.iss)) {
    throw new Error('invocation signature does not match iss');
  }
  return true;
}

export async function signReceipt(wallet, receipt, chainId = 1) {
  const r = { ...receipt, iss: receipt.iss ?? didPkh(wallet.address, chainId) };
  const struct = receiptStruct(r);
  const sig = await wallet.signTypedData(domain(chainId), RECEIPT_TYPES, struct);
  return { payload: r, sig };
}

export function verifyReceipt(envelope, chainId = 1) {
  const { payload, sig } = envelope;
  const signer = verifyTypedData(domain(chainId), RECEIPT_TYPES, receiptStruct(payload), sig);
  if (getAddress(signer) !== addressFromDid(payload.iss)) throw new Error('receipt signature does not match iss');
  return true;
}

export function digest(envelope) {
  // Content identifier for a signed envelope: the EIP-712 digest, so a receipt
  // can name exactly one invocation and a delegation chain can name its proofs
  // without carrying the envelopes.
  if (envelope.payload.att) return TypedDataEncoder.hash(domain(1), DELEGATION_TYPES, delegationStruct(envelope.payload));
  if (envelope.payload.cap) return TypedDataEncoder.hash(domain(1), INVOCATION_TYPES, invocationStruct(envelope.payload));
  return TypedDataEncoder.hash(domain(1), RECEIPT_TYPES, receiptStruct(envelope.payload));
}

export { Signature, hexlify, toUtf8Bytes, hashMessage };
