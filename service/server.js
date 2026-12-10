import http from 'node:http';
import { Wallet, JsonRpcProvider } from 'ethers';
import { canonicalJSON } from '../src/canonical.js';
import { didPkh, digest, signReceipt, verifyReceipt, hashBytes } from '../src/ucan.js';
import { validateInvocation, validateChain } from '../src/verify.js';

// A minimal "Filecoin Pay"-style service: it sells storage with USDFC, and the
// only way an agent can spend is by presenting a delegation chain from the
// wallet owner. The service is deliberately small; what matters for the RFP is
// that every decision it makes can be audited from the receipts it signs.
export function createService({ privateKey, chainId = 1, url = 'http://127.0.0.1:8787', clock = () => Math.floor(Date.now() / 1000) } = {}) {
  const serviceWallet = privateKey ? new Wallet(privateKey) : Wallet.createRandom();
  const serviceDid = didPkh(serviceWallet.address, chainId);
  const ledger = new Map(); // delegation digest -> { spent, receipts: [] }
  const receipts = [];

  function entry(key) {
    if (!ledger.has(key)) ledger.set(key, { spent: 0, receipts: [] });
    return ledger.get(key);
  }

  async function invoke({ chain, invocation: envelope }) {
    const now = clock();
    const { leaf, invocation: inv } = validateInvocation(envelope, chain, { audience: serviceDid, now, chainId });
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
    const receipt = await signReceipt(serviceWallet, {
      iss: serviceDid,
      aud: inv.iss,
      inv: digest(envelope),
      status,
      result: hashBytes(result),
      exp: now + 3600,
    }, chainId);
    state.spent = status === 0 ? next : state.spent;
    const record = { receipt, result, at: now };
    state.receipts.push(record);
    receipts.push(record);
    return { ok: status === 0, receipt, result };
  }

  const server = http.createServer(async (req, res) => {
    const send = (code, body) => {
      const data = JSON.stringify(body);
      res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) });
      res.end(data);
    };
    try {
      if (req.method === 'GET' && req.url === '/health') {
        return send(200, { ok: true, service: serviceDid, receipts: receipts.length });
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

  return { server, serviceDid, serviceWallet, receipts, ledger, invoke, url, verifyReceipt };
}

export async function withChain(chain) {
  return validateChain(chain);
}
