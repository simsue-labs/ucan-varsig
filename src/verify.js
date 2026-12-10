import { getAddress, id } from 'ethers';
import { canonicalJSON } from './canonical.js';
import { addressFromDid, digest, verifyDelegation, verifyInvocation } from './ucan.js';

// ---------------------------------------------------------------------------
// Capability matching
// ---------------------------------------------------------------------------

function matchResource(parent, child) {
  if (parent === child) return true;
  if (parent.endsWith('*')) return child.startsWith(parent.slice(0, -1));
  return false;
}

function matchAction(parent, child) {
  if (parent === child) return true;
  if (parent.endsWith('*')) return child.startsWith(parent.slice(0, -1));
  return false;
}

// Caveat ("nb") comparison. A child may only tighten what the parent granted.
// The rules are key conventions so that a new capability does not need a new
// verifier: max*/limit* are upper bounds, *Allow/*Allowlist are sets, expiresAt
// and any *At are deadlines, everything else must be identical.
function caveatSubset(parent, child) {
  for (const [key, cv] of Object.entries(child)) {
    const pv = parent[key];
    if (pv === undefined) return false; // child added a restriction the parent never granted scope for
    if (key.startsWith('max') || key.startsWith('limit')) {
      if (typeof cv !== 'number' || typeof pv !== 'number' || cv > pv) return false;
      continue;
    }
    if (key.endsWith('Allow') || key.endsWith('Allowlist')) {
      if (!Array.isArray(cv) || !Array.isArray(pv)) return false;
      if (!cv.every((v) => pv.includes(v))) return false;
      continue;
    }
    if (key === 'expiresAt' || key.endsWith('At') || key === 'until') {
      if (typeof cv !== 'number' || typeof pv !== 'number' || cv > pv) return false;
      continue;
    }
    if (typeof cv === 'boolean') {
      if (cv !== pv) return false;
      continue;
    }
    if (canonicalJSON(cv) !== canonicalJSON(pv)) return false;
  }
  return true;
}

export function capabilityCovers(parent, child) {
  return (
    matchResource(parent.with, child.with) &&
    matchAction(parent.can, child.can) &&
    caveatSubset(parent.nb ?? {}, child.nb ?? {})
  );
}

// ---------------------------------------------------------------------------
// Delegation chain
// ---------------------------------------------------------------------------

/**
 * Validate a chain ordered root-first. Returns the root issuer and the leaf
 * delegation, or throws with the exact reason the chain is rejected.
 */
export function validateChain(chain, { now = Math.floor(Date.now() / 1000), chainId = 1 } = {}) {
  if (!Array.isArray(chain) || chain.length === 0) throw new Error('empty delegation chain');
  for (const env of chain) {
    verifyDelegation(env, chainId);
    const p = env.payload;
    if (Number(p.exp) <= now) throw new Error(`delegation ${p.nnc} expired at ${p.exp}`);
    if (Number(p.nbf ?? 0) > now) throw new Error(`delegation ${p.nnc} not valid before ${p.nbf}`);
  }
  for (let i = 1; i < chain.length; i += 1) {
    const parent = chain[i - 1];
    const child = chain[i];
    if (addressFromDid(child.payload.iss) !== addressFromDid(parent.payload.aud)) {
      throw new Error('delegation chain is not linked: child issuer is not the parent audience');
    }
    if (!child.payload.prf.includes(digest(parent))) {
      throw new Error('child delegation does not name its parent proof');
    }
    if (Number(child.payload.exp) > Number(parent.payload.exp)) {
      throw new Error('child delegation outlives its parent');
    }
    if (Number(child.payload.nbf ?? 0) < Number(parent.payload.nbf ?? 0)) {
      throw new Error('child delegation starts before its parent');
    }
    for (const cap of child.payload.att) {
      if (!parent.payload.att.some((pc) => capabilityCovers(pc, cap))) {
        throw new Error(`delegation escalated capability ${cap.can} on ${cap.with}`);
      }
    }
  }
  return { root: chain[0].payload.iss, leaf: chain[chain.length - 1] };
}

/**
 * Validate an invocation against a chain and against the audience (the service).
 */
export function validateInvocation(invocation, chain, { audience, now = Math.floor(Date.now() / 1000), chainId = 1 } = {}) {
  const { leaf } = validateChain(chain, { now, chainId });
  verifyInvocation(invocation, chainId);
  const inv = invocation.payload;
  if (addressFromDid(inv.iss) !== addressFromDid(leaf.payload.aud)) {
    throw new Error('invocation issuer is not the audience of its delegation');
  }
  if (audience && getAddress(addressFromDid(inv.aud)) !== getAddress(addressFromDid(audience))) {
    throw new Error('invocation is addressed to a different service');
  }
  if (Number(inv.exp) <= now) throw new Error('invocation expired');
  // The invocation's own validity window must sit inside the leaf's. Without this,
  // an invocation written to start later is spendable now (a scheduled or stolen
  // authorisation consumed early), and one that outlives its delegation would be
  // honoured after the authority it rests on has expired.
  if (Number(inv.nbf ?? 0) > now) throw new Error(`invocation not valid before ${inv.nbf}`);
  if (Number(inv.exp) > Number(leaf.payload.exp)) {
    throw new Error('invocation outlives the delegation it names');
  }
  // An invocation that starts earlier than its delegation is left alone: its
  // validity is the intersection of the two windows, so it cannot be used before
  // the delegation is valid. Only the far end is a real gap, hence the check above.
  if (!inv.prf.includes(digest(chain[chain.length - 1]))) {
    throw new Error('invocation does not name the leaf delegation as proof');
  }
  // capabilityCovers already matches resource, action and caveats; there is no
  // second, weaker resource check to add here.
  if (!leaf.payload.att.some((cap) => capabilityCovers(cap, inv.cap))) {
    throw new Error(`invocation uses a capability the delegation did not grant: ${inv.cap.can} on ${inv.cap.with}`);
  }
  // The invocation's own caveats must also stay inside the granted ones.
  const granted = leaf.payload.att.filter((cap) => matchResource(cap.with, inv.cap.with) && matchAction(cap.can, inv.cap.can));
  if (!granted.some((cap) => caveatSubset(cap.nb ?? {}, inv.cap.nb ?? {}))) {
    throw new Error('invocation caveats exceed the delegated scope');
  }
  return { leaf, invocation: inv };
}

export function invocationDigest(invocation) {
  return digest(invocation);
}

export { id };
