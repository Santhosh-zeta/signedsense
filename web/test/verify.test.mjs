// The browser verifier must agree with the shared test vectors. Run: node --test web/test/*.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { coldguardCsv, decimal, decode, fromHex, hex, keyIdOf, readLog, verify } from "../signedsense.js";

const doc = JSON.parse(readFileSync(new URL("../../spec/test-vectors/vectors.json", import.meta.url)));
const pub = fromHex(doc.key.public_key);
const keys = [{ label: "test device", publicKey: pub }];

test("key id", async () => {
  assert.equal(hex(await keyIdOf(pub)), doc.key.key_id);
});

for (const v of doc.records) {
  test(`record vector ${v.name}`, async () => {
    const r = decode(fromHex(v.record));
    assert.equal(hex(r.body), v.body);
    assert.equal(r.boot, v.fields.boot);
    assert.equal(r.seq, v.fields.seq);
    assert.equal(r.timeMs, v.fields.time_ms);
    assert.deepEqual(r.readings, v.fields.readings);
    const rep = await verify(readLog(v.line), keys);
    assert.equal(hex(rep.devices[0].records[0].digest), v.digest);
  });
}

for (const lg of doc.logs) {
  test(`log vector ${lg.name}`, async () => {
    const rep = await verify(readLog(lg.lines.join("\n")), keys, lg.expect_heads);
    assert.equal(rep.passed, lg.passed);
    assert.deepEqual(rep.codes, lg.codes);
  });
}

test("decimal formatting", () => {
  assert.equal(decimal(437, -2), "4.37");
  assert.equal(decimal(-5, -2), "-0.05");
  assert.equal(decimal(-18250, -3), "-18.250");
  assert.equal(decimal(3, 2), "300");
  assert.equal(decimal(0, -1), "0.0");
});

test("binary log reads the same as lines", async () => {
  const clean = doc.logs.find((l) => l.name === "clean").lines;
  const raws = clean.map((l) => Uint8Array.from(atob(l.slice(4)), (c) => c.charCodeAt(0)));
  const all = new Uint8Array(raws.reduce((n, r) => n + r.length, 0));
  let o = 0;
  for (const r of raws) { all.set(r, o); o += r.length; }
  const rep = await verify(readLog(all), keys);
  assert.equal(rep.passed, true);
  assert.equal(rep.devices[0].records.length, clean.length);
});

test("ColdGuard export refuses a failing log and writes a passing one", async () => {
  const bad = doc.logs.find((l) => l.name === "deleted_record");
  const repBad = await verify(readLog(bad.lines.join("\n")), keys);
  assert.throws(() => coldguardCsv(repBad));
  assert.match(coldguardCsv(repBad, { allowGaps: true }), /^timestamp,temperature_celsius\n2025-12-01T00:00:00\+00:00,4\.50\n/);
  const good = doc.logs.find((l) => l.name === "clean");
  const csv = coldguardCsv(await verify(readLog(good.lines.join("\n")), keys));
  assert.equal(csv.trim().split("\n").length, good.lines.length + 1);
});
