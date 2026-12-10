#!/usr/bin/env node
// A suite that cannot fail proves nothing. Each mutant breaks one rule the RFP
// relies on; the suite must notice every one. The file is restored afterwards,
// and the run fails if the source was left changed.
//
//   node scripts/mutation_check.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';

const MUTANTS = [
  {
    name: 'caveat-upper-bound-ignored',
    file: 'src/verify.js',
    find: "if (typeof cv !== 'number' || typeof pv !== 'number' || cv > pv) return false;",
    replace: 'if (false) return false;',
    breaks: 'a child delegation may ask for more than its parent granted',
  },
  {
    name: 'chain-link-unchecked',
    file: 'src/verify.js',
    find: "if (addressFromDid(child.payload.iss) !== addressFromDid(parent.payload.aud)) {",
    replace: 'if (false) {',
    breaks: 'delegations that do not pass capability from parent to child',
  },
  {
    name: 'proof-link-unchecked',
    file: 'src/verify.js',
    find: 'if (!child.payload.prf.includes(digest(parent))) {',
    replace: 'if (false) {',
    breaks: 'a child that does not name the parent it extends',
  },
  {
    name: 'reservation-after-await',
    file: 'service/server.js',
    find: 'if (status === 0) state.spent = next;',
    replace: 'if (false) state.spent = next;',
    breaks: 'the spend is reserved before the receipt is signed (concurrent calls overshoot the limit)',
  },
  {
    name: 'pending-copy-not-awaited',
    file: 'service/server.js',
    find: 'if (prior.pending) return { ...(await prior.pending), replayed: true };',
    replace: '',
    breaks: 'a copy that arrives while the first is being signed waits for it',
  },
  {
    name: 'future-invocation-accepted',
    file: 'src/verify.js',
    find: 'if (Number(inv.nbf ?? 0) > now) throw new Error(`invocation not valid before ${inv.nbf}`);',
    replace: '',
    breaks: 'an invocation scheduled for later is spendable now',
  },
  {
    name: 'invocation-outlives-delegation',
    file: 'src/verify.js',
    find: 'if (Number(inv.exp) > Number(leaf.payload.exp)) {',
    replace: 'if (false) {',
    breaks: 'an invocation may claim validity past the delegation it rests on',
  },
  {
    name: 'replay-guard-removed',
    file: 'service/server.js',
    find: 'if (prior) {',
    replace: 'if (false) {',
    breaks: 'one authorisation is charged once (a retry becomes a second payment)',
  },
];

const TEST = ['--test', 'test/ucan.test.js', 'test/concurrency.test.js', 'test/window.test.js'];

function runSuite() {
  return spawnSync('node', TEST, { encoding: 'utf8' });
}

const baseline = runSuite();
if (baseline.status !== 0) {
  console.error('the suite fails before any mutant is applied; fix that first');
  console.error(baseline.stdout.slice(-2000));
  process.exit(2);
}

let caught = 0;
for (const mutant of MUTANTS) {
  const original = readFileSync(mutant.file, 'utf8');
  if (!original.includes(mutant.find)) {
    console.error(`mutant ${mutant.name}: anchor not found in ${mutant.file}`);
    process.exit(2);
  }
  try {
    writeFileSync(mutant.file, original.replace(mutant.find, mutant.replace));
    const out = runSuite();
    const failed = out.status !== 0;
    if (failed) caught += 1;
    console.log(`${failed ? 'caught ' : 'MISSED '} ${mutant.name} (${mutant.breaks})`);
    if (!failed) console.log(out.stdout.slice(-1200));
  } finally {
    writeFileSync(mutant.file, original);
  }
}

console.log(`\n${caught}/${MUTANTS.length} mutants caught`);
process.exit(caught === MUTANTS.length ? 0 : 1);
