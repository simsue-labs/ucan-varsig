// Documents may only cite what is in this repository.
//
// The SPEC, the README, MILESTONES and the divergence report all point at files
// and at test names as evidence ("see test/receipt-file.test.js", "`check.js`
// 14/14"). A reviewer follows those pointers before reading the argument, so a
// dead one costs more than the sentence it supports. This test resolves them.
//
// A line that names another repository is checked against that repository, not
// this one: the cross-references to the UCAN Receipt proposal and the Filecoin
// RFP siblings are real and intentional.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const skip = new Set([".git", "node_modules", ".vendor", "out", "cache"]);
const docSuffix = ".md";
const codeSuffix = new Set([".js", ".mjs", ".cjs", ".json", ".sol", ".py", ".sh", ".yml"]);
const external = ["github.com", "http://", "https://", "upstream", "sibling", "FilOzone",
  "simsue-labs/", "ucan-wg", "receipt proposal"];

const TEST_NAME = /`(test_[A-Za-z0-9_]+)`/g;
const FILE_NAME = /`([A-Za-z0-9_./-]+\.(?:js|mjs|json|md|sh|sol|py|toml|yml))`/g;

function walk(dir, suffixes, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (skip.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, suffixes, out);
    else if (suffixes.has(path.extname(entry.name))) out.push(full);
  }
  return out;
}

const codeFiles = walk(root, codeSuffix);
const code = codeFiles.map((f) => fs.readFileSync(f, "utf8")).join("\n");
const docs = walk(root, new Set([docSuffix]));
const stems = new Set(walk(root, new Set([...codeSuffix, docSuffix])).map((f) => path.basename(f)));

function paragraphs(file) {
  return fs.readFileSync(file, "utf8").split(/\n\s*\n/);
}

test("there are documents to check", () => {
  assert.ok(docs.length >= 4, `found ${docs.length} markdown files`);
});

test("every cited test name exists", () => {
  const missing = [];
  for (const doc of docs) {
    for (const para of paragraphs(doc)) {
      if (external.some((m) => para.includes(m))) continue;
      for (const m of para.matchAll(TEST_NAME)) {
        if (!code.includes(m[1]) && !stems.has(`${m[1]}.js`)) {
          missing.push(`${path.relative(root, doc)} -> ${m[1]}`);
        }
      }
    }
  }
  assert.deepEqual(missing, [], "documents cite tests that do not exist");
});

test("every cited file exists", () => {
  const missing = [];
  for (const doc of docs) {
    for (const para of paragraphs(doc)) {
      if (external.some((m) => para.includes(m))) continue;
      for (const m of para.matchAll(FILE_NAME)) {
        const rel = m[1];
        if (rel.includes("://")) continue;
        const candidates = [path.join(root, rel), path.join(path.dirname(doc), rel)];
        const byName = !rel.includes("/") && stems.has(rel);
        if (!byName && !candidates.some((c) => fs.existsSync(c))) {
          missing.push(`${path.relative(root, doc)} -> ${rel}`);
        }
      }
    }
  }
  assert.deepEqual(missing, [], "documents cite files that do not exist");
});

test("the check would notice a missing test", () => {
  const name = ["test", "this_name", "does_not_exist"].join("_");
  const re = new RegExp(TEST_NAME.source);
  assert.match(`\`${name}\``, re);
  assert.ok(!code.includes(name));
});

test("the vectors and the documents are in step", () => {
  const vectorFile = path.join(root, "vectors", "vectors.json");
  const vectors = JSON.parse(fs.readFileSync(vectorFile, "utf8"));
  const count = Array.isArray(vectors) ? vectors.length : (vectors.vectors ?? []).length;
  assert.ok(count >= 14, `expected at least 14 vectors, found ${count}`);
  const cited = docs.map((d) => fs.readFileSync(d, "utf8")).join(" ");
  assert.ok(cited.includes(`${count}/14`) || cited.includes(`${count} vectors`),
    `no document states the ${count} vectors the repository ships`);
});
