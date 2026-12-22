// SignedSense verifier for browsers and Node 20+. Same rules as the Python
// verifier (docs/SPEC.md section 7); nothing here sends data anywhere.
// SPDX-License-Identifier: Apache-2.0

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

export const DOMAIN = enc.encode("SignedSense record v1\0");
export const HEADER_LEN = 62;
export const READING_LEN = 8;
export const SIG_LEN = 64;
export const MAX_READINGS = 32;
export const FLAGS = { TIME_SYNCED: 0x01, BOOT_START: 0x02, CHAIN_START: 0x04, SENSOR_FAULT: 0x08 };
export const QUANTITIES = {
  0: ["unspecified", ""], 1: ["temperature", "°C"], 2: ["relative humidity", "%"], 3: ["pressure", "Pa"],
  4: ["voltage", "V"], 5: ["current", "A"], 6: ["illuminance", "lx"], 7: ["contact", ""], 8: ["battery", "%"],
  9: ["CO2", "ppm"], 10: ["PM2.5", "µg/m³"], 11: ["water level", "m"],
};

export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const fromHex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const isZero = (a) => a.every((x) => x === 0);

export function b64decode(s) {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) throw new Error("line is not valid base64");
  const bin = atob(s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function b64encode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

/** Exact decimal string of mantissa x 10^exponent. */
export function decimal(mantissa, exponent) {
  const neg = mantissa < 0;
  let digits = Math.abs(mantissa).toString();
  if (exponent >= 0) return (neg && mantissa !== 0 ? "-" : "") + digits + "0".repeat(exponent);
  const places = -exponent;
  digits = digits.padStart(places + 1, "0");
  const out = digits.slice(0, digits.length - places) + "." + digits.slice(digits.length - places);
  return (neg ? "-" : "") + out;
}

/** Parse one canonical v1 record; throws on anything else. */
export function decode(raw) {
  if (raw.length < HEADER_LEN + SIG_LEN) throw new Error(`record too short (${raw.length} bytes)`);
  const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  if (raw[0] !== 0x53 || raw[1] !== 0x53) throw new Error("bad magic");
  if (raw[2] !== 1) throw new Error(`unsupported version ${raw[2]}`);
  const count = raw[29];
  if (count > MAX_READINGS) throw new Error(`too many readings (${count})`);
  const expected = HEADER_LEN + count * READING_LEN + SIG_LEN;
  if (raw.length !== expected) throw new Error(`length ${raw.length} does not match ${count} readings`);
  const flags = raw[28];
  if (flags & 0xf0) throw new Error("reserved flag bits set");
  const boot = v.getUint32(12);
  const seq = v.getUint32(16);
  const prev = raw.slice(30, 62);
  if (boot === 0) throw new Error("boot counter starts at 1");
  if (Boolean(flags & FLAGS.BOOT_START) !== (seq === 0)) throw new Error("BOOT_START must be set exactly when seq is 0");
  if (Boolean(flags & FLAGS.CHAIN_START) !== isZero(prev)) throw new Error("CHAIN_START and an all-zero prev must go together");
  const readings = [];
  for (let i = 0; i < count; i++) {
    const o = HEADER_LEN + i * READING_LEN;
    if (raw[o + 3] !== 0) throw new Error("reserved reading byte is not zero");
    readings.push({ channel: raw[o], quantity: raw[o + 1], exponent: v.getInt8(o + 2), mantissa: v.getInt32(o + 4) });
  }
  const bodyLen = raw.length - SIG_LEN;
  return {
    alg: raw[3],
    keyId: raw.slice(4, 12),
    boot,
    seq,
    timeMs: Number(v.getBigInt64(20)),
    flags,
    prev,
    readings,
    body: raw.slice(0, bodyLen),
    signature: raw.slice(bodyLen),
  };
}

/** Read records from a text capture ("ss1:" lines anywhere) or a binary log. */
export function readLog(input, source = "log") {
  const bytes = typeof input === "string" ? enc.encode(input) : input;
  const entries = [];
  if (bytes[0] === 0x53 && bytes[1] === 0x53 && bytes[2] === 1) {
    let off = 0;
    while (off < bytes.length) {
      const where = `${source}@${off}`;
      if (bytes.length - off < HEADER_LEN) { entries.push({ source: where, error: "truncated record header" }); break; }
      const n = HEADER_LEN + bytes[off + 29] * READING_LEN + SIG_LEN;
      const raw = bytes.slice(off, off + n);
      try { entries.push({ source: where, record: decode(raw) }); } catch (e) { entries.push({ source: where, error: e.message }); }
      if (raw.length < n) break;
      off += n;
    }
    return entries;
  }
  const text = typeof input === "string" ? input : new TextDecoder().decode(bytes);
  text.split(/\r?\n/).forEach((line, i) => {
    if (line.length > 4096) return;
    const idx = line.indexOf("ss1:");
    if (idx < 0 || line.startsWith("ss1-key:", idx)) return;
    const where = `${source}:${i + 1}`;
    try {
      entries.push({ source: where, record: decode(b64decode(line.slice(idx + 4).trim())) });
    } catch (e) {
      entries.push({ source: where, error: e.message });
    }
  });
  return entries;
}

/** Public keys announced with "ss1-key:" lines. Never trusted on their own. */
export function keyLines(text) {
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const idx = line.indexOf("ss1-key:");
    if (idx < 0) continue;
    try {
      const k = b64decode(line.slice(idx + 8).trim());
      if (k.length === 65 && k[0] === 4 && !out.some((x) => equal(x, k))) out.push(k);
    } catch { /* ignore */ }
  }
  return out;
}

export async function sha256(bytes) {
  return new Uint8Array(await subtle.digest("SHA-256", bytes));
}

export async function keyIdOf(pub) {
  return (await sha256(pub)).slice(0, 8);
}

export async function fingerprintOf(pub) {
  return hex(await sha256(pub));
}

export const formatKeyId = (id) => hex(id).match(/..../g).join("-");

/** Parse a keyring JSON file (format 1) into [{label, publicKey}]. */
export async function parseKeyring(text) {
  const doc = JSON.parse(text);
  if (!doc || doc.signedsense_keyring !== 1 || !Array.isArray(doc.keys)) throw new Error("not a SignedSense keyring");
  const keys = [];
  for (const e of doc.keys) {
    const pub = b64decode(String(e.public_key || ""));
    if (pub.length !== 65 || pub[0] !== 4) throw new Error(`keyring entry '${e.label || ""}' is not a P-256 key`);
    if (e.key_id && e.key_id !== hex(await keyIdOf(pub))) throw new Error(`keyring entry '${e.label || ""}' has a key_id that does not match its key`);
    keys.push({ label: String(e.label || ""), publicKey: pub });
  }
  return keys;
}

export function keyringJson(keys) {
  return Promise.all(keys.map(async (k) => ({
    label: k.label,
    key_id: hex(await keyIdOf(k.publicKey)),
    fingerprint: await fingerprintOf(k.publicKey),
    public_key: b64encode(k.publicKey),
  }))).then((list) => JSON.stringify({ signedsense_keyring: 1, keys: list }, null, 2) + "\n");
}

const fmt = (r) => `boot ${r.boot} record ${r.seq}`;
const SEV = { error: 2, warning: 1, info: 0 };

/**
 * Verify entries against pinned keys ([{label, publicKey}]).
 * expectHeads: hex digests of records seen earlier that must still be present.
 */
export async function verify(entries, keys, expectHeads = []) {
  const findings = [];
  const add = (code, severity, message, extra = {}) => findings.push({ code, severity, message, ...extra });
  const pinned = new Map();
  for (const k of keys) {
    const id = hex(await keyIdOf(k.publicKey));
    const cryptoKey = await subtle.importKey("raw", k.publicKey, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    pinned.set(id, { ...k, cryptoKey, keyId: id });
  }
  const unknown = new Map();
  let unsupported = 0;
  const byDevice = new Map();

  for (const e of entries) {
    const r = e.record;
    if (!r) { add("malformed", "error", `cannot read record: ${e.error}`, { source: e.source }); continue; }
    if (r.alg !== 1) { unsupported++; continue; }
    const id = hex(r.keyId);
    const p = pinned.get(id);
    if (!p) { unknown.set(id, (unknown.get(id) || 0) + 1); continue; }
    const signed = concat(DOMAIN, r.body);
    const ok = await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, p.cryptoKey, r.signature, signed);
    if (!ok) {
      add("bad_signature", "error", `${fmt(r)} of '${p.label}' has an invalid signature: its content was changed or it was not made by this device`, { keyId: id, boot: r.boot, seq: r.seq, source: e.source });
      continue;
    }
    r.digest = await sha256(signed);
    if (!byDevice.has(id)) byDevice.set(id, []);
    byDevice.get(id).push({ e, r });
  }
  if (unsupported) add("unsupported_alg", "error", `${unsupported} record(s) use a signature algorithm this verifier does not know`);
  for (const [id, n] of unknown) add("unknown_key", "error", `${n} record(s) from device ${formatKeyId(fromHex(id))}, whose key is not pinned; they were not checked`, { keyId: id });

  const devices = [];
  const seen = new Set();
  for (const [id, items] of byDevice) {
    const p = pinned.get(id);
    const label = p.label || formatKeyId(fromHex(id));
    const byPos = new Map();
    let dups = 0;
    for (const { e, r } of items) {
      const key = `${r.boot}:${r.seq}`;
      const prior = byPos.get(key);
      if (!prior) byPos.set(key, r);
      else if (equal(prior.digest, r.digest)) dups++;
      else add("fork", "error", `two different signed records claim ${fmt(r)} of '${label}'. The device state was rolled back or its key is in someone else's hands`, { keyId: id, boot: r.boot, seq: r.seq, source: e.source });
    }
    if (dups) add("duplicate", "warning", `${dups} duplicate record(s) of '${label}' counted once`, { keyId: id });
    const recs = [...byPos.values()].sort((a, b) => a.boot - b.boot || a.seq - b.seq);
    recs.forEach((r) => seen.add(hex(r.digest)));
    const gaps = [];
    const first = recs[0];
    if (!(first.flags & FLAGS.CHAIN_START)) add("starts_mid_chain", "info", `the log of '${label}' starts at ${fmt(first)}; earlier records are not in this log`, { keyId: id, boot: first.boot, seq: first.seq });
    for (let i = 1; i < recs.length; i++) {
      const p0 = recs[i - 1], c = recs[i];
      if (c.flags & FLAGS.CHAIN_START) {
        add("chain_restart", "error", `'${label}' started a new chain at ${fmt(c)}: it lost or erased its stored state, so records before this point may be missing`, { keyId: id, boot: c.boot, seq: c.seq });
      } else if (c.boot === p0.boot) {
        if (c.seq !== p0.seq + 1) {
          const missing = c.seq - p0.seq - 1;
          gaps.push({ after: p0, before: c, missing });
          add("missing_records", "error", `${missing} record(s) of '${label}' are missing between ${fmt(p0)} and ${fmt(c)}`, { keyId: id, boot: c.boot, seq: c.seq });
        } else if (!equal(c.prev, p0.digest)) {
          add("chain_broken", "error", `${fmt(c)} of '${label}' does not link to the record before it`, { keyId: id, boot: c.boot, seq: c.seq });
        }
      } else if (c.seq !== 0) {
        gaps.push({ after: p0, before: c, missing: null });
        add("missing_records", "error", `records of '${label}' are missing between ${fmt(p0)} and ${fmt(c)}, including at least the first ${c.seq} of boot ${c.boot}`, { keyId: id, boot: c.boot, seq: c.seq });
      } else if (!equal(c.prev, p0.digest)) {
        gaps.push({ after: p0, before: c, missing: null });
        add("missing_records", "error", `records of '${label}' are missing after ${fmt(p0)}: boot ${c.boot} does not continue from it`, { keyId: id, boot: c.boot, seq: c.seq });
      } else if (c.boot > p0.boot + 1) {
        add("boots_without_records", "info", `'${label}' restarted ${c.boot - p0.boot - 1} time(s) without logging before boot ${c.boot}; no records are missing`, { keyId: id, boot: c.boot, seq: c.seq });
      }
      const sameBoot = c.boot === p0.boot;
      const bothSynced = Boolean(c.flags & p0.flags & FLAGS.TIME_SYNCED);
      if (c.timeMs && p0.timeMs && c.timeMs < p0.timeMs && (sameBoot || bothSynced)) {
        add("time_backwards", "warning", `${fmt(c)} of '${label}' has an earlier time than the record before it`, { keyId: id, boot: c.boot, seq: c.seq });
      }
    }
    const unsynced = recs.filter((r) => !(r.flags & FLAGS.TIME_SYNCED)).length;
    const faults = recs.filter((r) => r.flags & FLAGS.SENSOR_FAULT).length;
    if (unsynced) add("time_not_synced", "warning", `${unsynced} of ${recs.length} record(s) of '${label}' have times from an unsynchronised clock`, { keyId: id });
    if (faults) add("sensor_fault", "warning", `${faults} record(s) of '${label}' report a sensor fault`, { keyId: id });
    devices.push({ keyId: id, label: p.label, records: recs, gaps });
  }
  for (const h of expectHeads) {
    if (!seen.has(h.toLowerCase())) add("truncated", "error", `the expected record ${h.slice(0, 16)}... is not in this log; records were removed from its end or it is a different log`);
  }
  findings.sort((a, b) => SEV[b.severity] - SEV[a.severity] || (a.boot ?? 0) - (b.boot ?? 0) || (a.seq ?? 0) - (b.seq ?? 0));
  const errors = findings.filter((f) => f.severity === "error");
  return {
    passed: errors.length === 0,
    entries: entries.length,
    findings,
    devices,
    codes: [...new Set(findings.map((f) => f.code))].sort(),
  };
}

/** ColdGuard CSV (timestamp,temperature_celsius) from a passing report. Throws otherwise. */
export function coldguardCsv(report, { channel = 0, allowGaps = false } = {}) {
  const blocking = report.findings.filter((f) => f.severity === "error" && !(allowGaps && f.code === "missing_records"));
  if (blocking.length) throw new Error("the log did not pass verification, so its readings are not exported");
  if (report.devices.length !== 1) throw new Error(`the log holds ${report.devices.length} verified devices; export one at a time`);
  const rows = ["timestamp,temperature_celsius"];
  for (const r of report.devices[0].records) {
    if (!r.timeMs) throw new Error(`${fmt(r)} has no time, so it cannot be placed on a timeline`);
    const t = r.readings.find((x) => x.channel === channel && x.quantity === 1);
    if (!t) continue;
    const iso = new Date(r.timeMs).toISOString().replace(/\.000Z$/, "+00:00").replace(/Z$/, "+00:00");
    rows.push(`${iso},${decimal(t.mantissa, t.exponent)}`);
  }
  if (rows.length === 1) throw new Error(`no temperature readings on channel ${channel}`);
  return rows.join("\n") + "\n";
}
