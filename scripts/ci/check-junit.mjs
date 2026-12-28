#!/usr/bin/env node
// Fail unless a node:test JUnit report shows exactly the expected run:
//   node scripts/ci/check-junit.mjs <report.xml> --expect-tests N
// Requires: N test cases executed, 0 failures, 0 errors, 0 skipped.
// Reads the XML structurally (testcase elements), not by grepping messages.
import { readFileSync } from "node:fs";

const [file, flag, nRaw] = process.argv.slice(2);
if (!file || flag !== "--expect-tests" || !/^\d+$/.test(nRaw ?? "")) {
  console.error("usage: check-junit.mjs <report.xml> --expect-tests N");
  process.exit(2);
}
const xml = readFileSync(file, "utf8");
const cases = [...xml.matchAll(/<testcase\b[^>]*?(?:\/>|>([\s\S]*?)<\/testcase>)/g)];
let failed = 0, skipped = 0;
const bad = [];
for (const m of cases) {
  const body = m[1] ?? "";
  const name = (m[0].match(/\bname="([^"]*)"/) ?? [])[1] ?? "(unnamed)";
  if (/<skipped\b/.test(body)) { skipped++; bad.push(`skipped: ${name}`); }
  if (/<(failure|error)\b/.test(body)) { failed++; bad.push(`failed: ${name}`); }
}
const executed = cases.length - skipped;
console.log(`junit ${file}: cases=${cases.length} executed=${executed} failed=${failed} skipped=${skipped} expected=${nRaw}`);
for (const b of bad) console.log(`  ${b}`);
if (failed || skipped || executed !== Number(nRaw)) {
  console.log(`::error::HSM run must execute exactly ${nRaw} tests with 0 failures and 0 skips`);
  process.exit(1);
}
