# Milestones, criterion by criterion

The application promises three milestones. This file states, for each acceptance criterion,
what exists today, where to check it, and what is honestly not done yet. It is written this
way on purpose: a reviewer who finds an unmet criterion described here can trust the ones
marked met, and a criterion that is met only in part says which part.

Status as of 2026-12-11. Everything marked `met` is reproducible from a clean checkout; the
commands are in the second column of each table.

## M1 — Codec v1 and interop test vectors (due 2027-01-16, $6,000)

| criterion | status | evidence / command |
| --- | --- | --- |
| `SPEC.md` v1 published in the repository | **met, as 1.0-rc1** | `SPEC.md` declares 1.0-rc1 with its status block: type sets, canonical JSON, identifiers, proof binding and validation order are frozen; the tag stays `rc1` because the UCAN maintainers have not reviewed it (§10 also lists what is deliberately unspecified). Calling this v1 while it is unreviewed would be the kind of claim this file exists to avoid. |
| the suite passes 12 or more vectors including the negative cases | **met: 14** | `node vectors/check.js` → `all 14 vectors ok`. Five are negative: expired, not-yet-valid, expiry boundary, escalated capability, wrong audience, plus the invocation window pair. |
| the vector file is regenerated and re-checked by an independent script in CI | **met** | CI runs `node vectors/generate.js && node vectors/check.js` and `node vectors/check-webauthn.js`, then `git diff --exit-code vectors/webauthn.json`. `vectors/check.js` is an independent code path (rebuilds the struct, recomputes the digest, recovers the signer, re-runs the verifier). Two further consumers are in CI as well: `go-interop` and `rust-interop`. |
| every rule a second implementation must follow is written down in the spec, not only in code | **met** | §1–§9 are normative; §4 carries the canonical-JSON rules and the `message`-versus-`messagePlain` distinction; §6 the validation order; the six reader-level rules that bit the Go and Rust ports are listed in `docs/DIVERGENCES.md`. |

## M2 — Cross-implementation interop and the Filecoin Pay reference flow (due 2027-02-16, $6,000)

| criterion | status | evidence / command |
| --- | --- | --- |
| `vectors.json` passes in JS, Rust and Go inside CI | **met for digests and signers** | JS `test` job, `go-interop` and `rust-interop` jobs all pass 14/14 EIP-712 vectors and 4/4 WebAuthn vectors. Each consumer recomputes the digest and recovers the signer with no shared code. |
| … returning identical **accept/reject decisions** | **met** | `--auth` in both consumers rebuilds the struct from the payload, verifies the signature against it, and applies the rules: expiry and its boundary, future `nbf`, escalation, attenuation on a two-link chain, the invocation's window, audience, proof linkage and caveat narrowing. All 12 decisions match, with the reference's reason strings (`go run . vectors/vectors.json --auth`, `cargo run --release -- … --auth`). |
| the reference flow runs from a clean checkout with one command | **met** | `npm run demo` — three payments against a 5 USDFC delegation (2, 2.5, 1) yielding two approvals and one refusal, plus three attack cases rejected with reasons. Offline, fixed keys. |
| the Filecoin Pay shape (USDFC budget, payee allowlist, expiry) | **met** | The demo delegation is exactly `spend up to 5 USDFC on Filecoin Pay for 7 days, only for payee f01234`; the service enforces the cumulative budget itself rather than trusting the agent. |
| receipts persist and verify offline; a tampered receipt is rejected | **met** | `scripts/verify-receipt.js` verifies a receipt file with no service running: signature against `iss`, optional pinning to the invocation (`--invocation`), and a refusal for a settled-nothing or expired receipt. `test/receipt-file.test.js` proves a tampered receipt is refused and that a receipt for another invocation fails the pin. |
| a short written report lists every divergence found between implementations and how it was resolved | **met** | `docs/DIVERGENCES.md`, seven entries, each with the failure and the resolution. |

## M3 — Receipt specification proposal and developer documentation (due 2027-03-16, $6,000)

| criterion | status | evidence |
| --- | --- | --- |
| a pull request or issue in the UCAN Receipt repository carrying the proposed fields and vectors | **not started** | `SPEC.md` §9 drafts the fields (`iss, aud, inv, status, result, exp`); the proposal itself, with vectors, needs to be opened upstream. |
| a docs page a developer can follow end to end against the reference service | **met** | `docs/GUIDE.md`: four steps (wallet signature, off-chain chain verification, budget enforcement with the reserve-first rule, receipt verification), each with the command or code that produces it, and the edge cases stated. It doubles as the M3 video script. |
| a demo video under five minutes | **met: 90 seconds** | `docs/demo.mp4`, drawn from real output rather than a screen recording: `scripts/demo_video_capture.mjs` runs the reference flow and the offline verifier, and `scripts/demo_video.py` draws the frames from what it printed (`data/capture.json` is kept with it). The clip shows the 5 USDFC delegation, 2 → 4.5 of 5 spent, the third order refused, three attacks refused with reasons, a receipt verifying offline, and the same receipt rejected once one field is changed. |
| maintainer feedback recorded together with the changes made in response | **not started** | Depends on the two items above. |

## What this table changes about the work

The next three things, in order, are the ones the table marks as missing and that do not
depend on anyone outside this repository:

1. the UCAN Receipt proposal with these vectors attached, opened upstream;
2. the demo video under five minutes, following `docs/GUIDE.md`;
3. maintainer feedback and the changes made in response, after the proposal is open.
