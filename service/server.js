import http from 'node:http';
import { Wallet, JsonRpcProvider } from 'ethers';
import { canonicalJSON } from '../src/canonical.js';
import { didPkh, digest, signReceipt, verifyReceipt, hashBytes } from '../src/ucan.js';
import { validateInvocation, validateChain } from '../src/verify.js';

// A minimal "Filecoin Pay"-style service: it sells storage with USDFC, and the
// only way an agent can spend is by presenting a delegation chain from the
// wallet owner. The service is deliberately small; what matters for the RFP is
// that every decision it makes can be audited from the receipts it signs.
export function createService({ privateKey, chainId = 1, url = 'http://127.0.0.1:8787', clock = () => Math.floor(Date.now() / 1000), replayTtl = 3600 } = {}) {
  const serviceWallet = privateKey ? new Wallet(privateKey) : Wallet.createRandom();
  const serviceDid = didPkh(serviceWallet.address, chainId);
  const ledger = new Map(); // delegation digest -> { spent, receipts: [] }
  const receipts = [];
  // Idempotency: an invocation is one authorisation, however many times the
  // agent retries it. Keyed by the signed digest, so the same bytes always name
  // the same charge, and by nonce, so two different payloads cannot share one.
  const seen = new Map();   // invocation digest -> { out, at, nonce }
  const nonces = new Map(); // invocation nonce -> invocation digest

  function prune(now) {
    for (const [key, row] of seen) {
      if (now - row.at > replayTtl) {
        seen.delete(key);
        if (nonces.get(row.nonce) === key) nonces.delete(row.nonce);
      }
    }
  }

  function entry(key) {
    if (!ledger.has(key)) ledger.set(key, { spent: 0, receipts: [] });
    return ledger.get(key);
  }

  async function invoke({ chain, invocation: envelope }) {
    const now = clock();
    const { leaf, invocation: inv } = validateInvocation(envelope, chain, { audience: serviceDid, now, chainId });
    const invDigest = digest(envelope);
    prune(now);
    const prior = seen.get(invDigest);
    if (prior) {
      // Same authorisation, sent again: the same receipt comes back and the
      // ledger does not move. A retry is not a second payment.
      // If the first copy is still being signed, wait for it: two requests that
      // arrive together must produce one receipt, not two.
      if (prior.pending) return { ...(await prior.pending), replayed: true };
      return { ...prior.out, replayed: true };
    }
    const bound = nonces.get(String(inv.nnc));
    if (bound !== undefined && bound !== invDigest) {
      throw new Error('invocation nonce reused with a different payload');
    }
    const args = inv.cap.args ?? inv.args ?? {};
    const capCaveats = leaf.payload.att.find((c) => c.can === inv.cap.can)?.nb ?? {};
    const key = digest(chain[chain.length - 1]);
    const state = entry(key);

    // Cumulative enforcement: a delegation says "up to X", so the service keeps
    // the running total itself instead of trusting the agent's own accounting.
    const limit = Number(capCaveats.maxAmount ?? 0);
    const perCall = Math.min(Number(inv.cap.nb?.maxAmount ?? Infinity), limit);
    const amount = Number(args.amount ?? 0);
    const next = state.spent + amount;
    const allow = capCaveats.payeeAllow ?? inv.cap.nb?.payeeAllow;
    const currency = capCaveats.currency ?? inv.cap.nb?.currency;
    const scopeOk =
      (currency === undefined || currency === args.currency) &&
      (allow === undefined || (Array.isArray(allow) && allow.includes(args.payee)));
    const status = amount > 0 && amount <= perCall && scopeOk && next <= limit ? 0 : 1;
    const result = {
      action: inv.cap.can,
      resource: inv.cap.with,
      amount,
      currency: args.currency ?? 'USDFC',
      payee: args.payee ?? null,
      spentBefore: state.spent,
      spentAfter: status === 0 ? next : state.spent,
      delegatedLimit: limit,
      reason:
        status === 0
          ? 'ok'
          : amount <= 0
            ? 'invalid amount'
            : !scopeOk
              ? 'outside delegated scope'
              : amount > perCall
                ? 'above the per-invocation cap'
                : 'delegated limit exceeded',
    };
    // Reserve the authorisation and the spend *before* the first await. Signing
    // is asynchronous, so the check above and the write below were separated by a
    // suspension point: two copies arriving in the same tick both passed the
    // check and both took a receipt (and two different invocations both read the
    // same `spent` and could overshoot the cumulative limit). The reservation is
    // rolled back if signing throws, so a failure never spends.
    const spentBefore = state.spent;
    let settle;
    let fail;
    const pendingOut = new Promise((resolve, reject) => { settle = resolve; fail = reject; });
    pendingOut.catch(() => {});   // a rollback nobody is waiting on is not an error
    const row = { out: null, at: now, nonce: String(inv.nnc), pending: pendingOut };
    seen.set(invDigest, row);
    nonces.set(String(inv.nnc), invDigest);
    if (status === 0) state.spent = next;

    let receipt;
    try {
      receipt = await signReceipt(serviceWallet, {
        iss: serviceDid,
        aud: inv.iss,
        inv: digest(envelope),
        status,
        result: hashBytes(result),
        exp: now + 3600,
      }, chainId);
    } catch (err) {
      state.spent = spentBefore;
      seen.delete(invDigest);
      if (nonces.get(String(inv.nnc)) === invDigest) nonces.delete(String(inv.nnc));
      fail(err);
      throw err;
    }
    const record = { receipt, result, at: now };
    state.receipts.push(record);
    receipts.push(record);
    const out = { ok: status === 0, receipt, result };
    row.out = out;
    row.pending = null;
    settle(out);
    return out;
  }

  const server = http.createServer(async (req, res) => {
    const send = (code, body) => {
      const data = JSON.stringify(body);
      res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) });
      res.end(data);
    };
    try {
      if (req.method === 'GET' && req.url === '/health') {
        return send(200, { ok: true, service: serviceDid, receipts: receipts.length, authorisations: seen.size });
      }
      if (req.method === 'GET' && req.url === '/wallets') {
        return send(200, { service: serviceDid, address: serviceWallet.address });
      }
      if (req.method === 'GET' && req.url === '/receipts') {
        return send(200, { count: receipts.length, receipts });
      }
      if (req.method === 'POST' && req.url === '/invoke') {
        let raw = '';
        for await (const chunk of req) raw += chunk;
        const body = JSON.parse(raw || '{}');
        try {
          const out = await invoke(body);
          return send(200, out);
        } catch (err) {
          return send(400, { ok: false, error: err.message });
        }
      }
      return send(404, { ok: false, error: 'not found' });
    } catch (err) {
      return send(500, { ok: false, error: err.message });
    }
  });

  return { server, serviceDid, serviceWallet, receipts, ledger, seen, invoke, url, verifyReceipt };
}

export async function withChain(chain) {
  return validateChain(chain);
}
