// SignedSense web verifier. All work happens in this page.
// SPDX-License-Identifier: Apache-2.0
import {
  coldguardCsv,
  decimal,
  fingerprintOf,
  formatKeyId,
  fromHex,
  hex,
  keyIdOf,
  keyLines,
  parseKeyring,
  readLog,
  verify,
  FLAGS,
} from "./signedsense.js";

const $ = (id) => document.getElementById(id);
const state = { logText: "", logBytes: null, logName: "pasted log", keys: [], report: null };

function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const c of children) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}

function svg(tag, attrs = {}) {
  const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
}

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

const fmtTime = (ms) =>
  ms ? new Date(ms).toISOString().replace("T", " ").replace(/:\d\d\.\d+Z$/, " UTC") : "no time";

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// --- inputs ---------------------------------------------------------------

function setLog(text, bytes, name) {
  state.logText = text;
  state.logBytes = bytes;
  state.logName = name;
  if (bytes) $("log-text").value = `(binary log ${name}, ${bytes.length} bytes)`;
  else if ($("log-text").value !== text) $("log-text").value = text;
  state.report = null;
  $("result").hidden = true;
  showAnnounced();
  refresh();
}

async function readFile(file) {
  const buf = new Uint8Array(await file.arrayBuffer());
  const isBinary = buf[0] === 0x53 && buf[1] === 0x53 && buf[2] === 1;
  return isBinary ? { bytes: buf, text: "" } : { bytes: null, text: new TextDecoder().decode(buf) };
}

async function addKeysFrom(text, labelHint) {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    for (const k of await parseKeyring(trimmed)) await pin(k.publicKey, k.label);
    return;
  }
  const found = keyLines(trimmed.includes("ss1-key:") ? trimmed : `ss1-key:${trimmed.replace(/\s+/g, "")}`);
  if (!found.length) throw new Error("no public key found in that file");
  for (const k of found) await pin(k, labelHint);
}

async function pin(publicKey, label) {
  const id = hex(await keyIdOf(publicKey));
  if (state.keys.some((k) => k.id === id)) return;
  state.keys.push({ id, label: label || formatKeyId(await keyIdOf(publicKey)), publicKey, fingerprint: await fingerprintOf(publicKey) });
  renderKeys();
  showAnnounced();
  refresh();
}

function renderKeys() {
  const box = $("key-list");
  box.replaceChildren();
  if (!state.keys.length) {
    box.append(el("p", { class: "muted" }, "No keys yet. Open a keyring file, or pin a key the log announces below."));
    return;
  }
  for (const k of state.keys) {
    box.append(
      el(
        "div",
        { class: "key" },
        el("b", {}, k.label),
        el("button", { type: "button", class: "small secondary", onclick: () => { state.keys = state.keys.filter((x) => x !== k); renderKeys(); showAnnounced(); refresh(); } }, "Remove"),
        el("code", {}, k.fingerprint),
      ),
    );
  }
}

async function showAnnounced() {
  const box = $("announced");
  const announced = state.logText ? keyLines(state.logText) : [];
  const fresh = [];
  for (const k of announced) {
    const id = hex(await keyIdOf(k));
    if (!state.keys.some((x) => x.id === id)) fresh.push({ k, fp: await fingerprintOf(k) });
  }
  box.replaceChildren();
  box.hidden = fresh.length === 0;
  for (const { k, fp } of fresh) {
    box.append(
      el("p", {}, "This log announces a device key. Pin it only if this fingerprint matches the one on the device label:"),
      el("span", { class: "fp" }, fp),
      el("button", { type: "button", class: "small", onclick: () => pin(k, "Pinned from this log") }, "The fingerprint matches, pin it"),
    );
  }
}

function refresh() {
  const hasLog = Boolean(state.logBytes || state.logText.trim());
  $("verify-btn").disabled = !hasLog || state.keys.length === 0;
  $("status").textContent = !hasLog ? "Add a log to begin." : state.keys.length ? "" : "Add a trusted key to verify.";
}

function dropZone(panel, onFile) {
  panel.addEventListener("dragover", (e) => { e.preventDefault(); panel.classList.add("drag"); });
  panel.addEventListener("dragleave", () => panel.classList.remove("drag"));
  panel.addEventListener("drop", async (e) => {
    e.preventDefault();
    panel.classList.remove("drag");
    const f = e.dataTransfer.files[0];
    if (f) await onFile(f);
  });
}

async function onLogFile(f) {
  const { bytes, text } = await readFile(f);
  setLog(text, bytes, f.name);
}

async function onKeyFile(f) {
  try {
    await addKeysFrom(await f.text(), f.name.replace(/\.[^.]+$/, ""));
  } catch (e) {
    $("status").textContent = `Could not read keys: ${e.message}`;
  }
}

// --- verification and results -----------------------------------------------

async function run() {
  $("status").textContent = "Checking signatures...";
  const head = $("expect-head").value.trim().toLowerCase();
  if (head && !/^[0-9a-f]{64}$/.test(head)) {
    $("status").textContent = "The digest must be 64 hex characters.";
    return;
  }
  const entries = readLog(state.logBytes || state.logText, state.logName);
  const report = await verify(entries, state.keys, head ? [head] : []);
  state.report = report;
  $("status").textContent = `${plural(entries.length, "record")} read.`;
  render(report);
}

function render(report) {
  $("result").hidden = false;
  const errors = report.findings.filter((f) => f.severity === "error");
  const warnings = report.findings.filter((f) => f.severity === "warning");
  const v = $("verdict");
  v.className = `verdict ${report.passed ? "pass" : "fail"}`;
  let title;
  let detail;
  if (!report.entries) {
    title = "No records found";
    detail = "Nothing in this input starts with ss1:. Check that you captured the device's serial output.";
  } else if (report.passed) {
    title = "No tampering found";
    detail = `Every reading carries a valid signature from a pinned device, and none is missing or out of order.${warnings.length ? ` ${warnings.length === 1 ? "One warning below is" : `${warnings.length} warnings below are`} worth reading.` : ""}`;
  } else {
    title = "Do not trust this log";
    detail = `${plural(errors.length, "problem")} found. ${errors[0].message.replace(/^./, (c) => c.toUpperCase())}.`;
  }
  v.replaceChildren(
    el("div", { class: "mark", "aria-hidden": "true" }, report.passed && report.entries ? "✓" : "✕"),
    el("div", {}, el("h2", {}, title), el("p", {}, detail)),
  );

  const devs = $("devices");
  devs.replaceChildren();
  for (const d of report.devices) {
    const first = d.records[0];
    const last = d.records[d.records.length - 1];
    const missing = d.gaps.reduce((n, g) => n + (g.missing ?? 0), 0);
    const unknownGaps = d.gaps.filter((g) => g.missing === null).length;
    devs.append(
      el(
        "div",
        { class: "device" },
        stat("Device", d.label || formatKeyId(fromHex(d.keyId))),
        stat("Verified records", d.records.length.toLocaleString()),
        stat("Missing", missing || unknownGaps ? `${missing}${unknownGaps ? " + unknown" : ""}` : "none"),
        stat("Span", `${fmtTime(first.timeMs)} to ${fmtTime(last.timeMs)}`),
      ),
      el(
        "p",
        { class: "digest" },
        "Last record digest: ",
        el("code", { class: "mono" }, hex(last.digest)),
        el("button", { type: "button", class: "small secondary", onclick: () => navigator.clipboard?.writeText(hex(last.digest)) }, "Copy"),
      ),
    );
  }

  drawChart(report);

  const list = $("findings");
  list.replaceChildren();
  if (!report.findings.length) list.append(el("li", {}, "Nothing to report."));
  for (const f of report.findings) {
    list.append(el("li", { class: f.severity }, el("span", { class: "code" }, f.code), f.message, f.source ? ` (${f.source})` : ""));
  }
  $("csv-btn").disabled = !report.passed || report.devices.length !== 1;
  $("csv-btn").title = report.passed ? "" : "A log that failed verification is not exported.";
  $("result").scrollIntoView({ behavior: "smooth", block: "start" });
}

function stat(k, v) {
  return el("div", { class: "stat" }, el("div", { class: "k" }, k), el("div", { class: "v" }, v));
}

function drawChart(report) {
  const wrap = $("chart-wrap");
  const box = $("chart");
  box.replaceChildren();
  const dev = report.devices[0];
  const pts = [];
  for (const r of dev?.records ?? []) {
    const t = r.readings.find((x) => x.quantity === 1);
    if (t && r.timeMs) pts.push({ x: r.timeMs, y: Number(decimal(t.mantissa, t.exponent)), synced: Boolean(r.flags & FLAGS.TIME_SYNCED) });
  }
  wrap.hidden = pts.length < 2;
  if (pts.length < 2) return;

  const W = 960, H = 300, L = 44, R = 12, T = 12, B = 30;
  const x0 = pts[0].x, x1 = pts[pts.length - 1].x;
  let y0 = Math.min(0, ...pts.map((p) => p.y)), y1 = Math.max(10, ...pts.map((p) => p.y));
  const pad = (y1 - y0) * 0.08;
  y0 -= pad;
  y1 += pad;
  const sx = (x) => L + ((x - x0) / Math.max(1, x1 - x0)) * (W - L - R);
  const sy = (y) => T + (1 - (y - y0) / (y1 - y0)) * (H - T - B);
  const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Temperature over time from verified readings" });

  const defs = svg("defs");
  const pat = svg("pattern", { id: "hatch", width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
  pat.append(svg("rect", { width: 6, height: 6, fill: "#fbeceb" }), svg("rect", { width: 3, height: 6, fill: "#f2b8b5" }));
  defs.append(pat);
  s.append(defs);

  const grid = svg("g", { class: "grid axis" });
  const step = (y1 - y0) > 30 ? 10 : 5;
  for (let y = Math.ceil(y0 / step) * step; y <= y1; y += step) {
    grid.append(svg("line", { x1: L, x2: W - R, y1: sy(y), y2: sy(y) }));
    const t = svg("text", { x: L - 8, y: sy(y) + 4, "text-anchor": "end" });
    t.textContent = `${y}°`;
    grid.append(t);
  }
  const ticks = 6;
  for (let i = 0; i <= ticks; i++) {
    const x = x0 + ((x1 - x0) * i) / ticks;
    const t = svg("text", { x: sx(x), y: H - 8, "text-anchor": i === 0 ? "start" : i === ticks ? "end" : "middle" });
    const d = new Date(x);
    t.textContent = `${d.toISOString().slice(5, 10)} ${d.toISOString().slice(11, 16)}`;
    grid.append(t);
  }
  s.append(grid);
  s.append(svg("rect", { x: L, width: W - L - R, y: sy(8), height: sy(2) - sy(8), fill: "#e7f3ef" }));

  for (const g of dev.gaps) {
    if (!g.after.timeMs || !g.before.timeMs) continue;
    s.append(svg("rect", { x: sx(g.after.timeMs), width: Math.max(3, sx(g.before.timeMs) - sx(g.after.timeMs)), y: T, height: H - T - B, fill: "url(#hatch)" }));
  }

  // Break the line at gaps so a missing stretch is never drawn as if it were measured.
  const gapStarts = new Set(dev.gaps.map((g) => g.after.timeMs));
  let d = "";
  pts.forEach((p, i) => {
    d += `${i === 0 || gapStarts.has(pts[i - 1].x) ? "M" : "L"}${sx(p.x).toFixed(1)},${sy(p.y).toFixed(1)}`;
  });
  s.append(svg("path", { d, fill: "none", stroke: "#0b5d4b", "stroke-width": 1.8, "stroke-linejoin": "round" }));
  const hot = pts.filter((p) => p.y > 8 || p.y < 2);
  for (const p of hot) s.append(svg("circle", { cx: sx(p.x), cy: sy(p.y), r: 2.2, fill: "#b3261e" }));
  box.append(s);
}

// --- wiring ------------------------------------------------------------------

$("log-text").addEventListener("input", (e) => setLog(e.target.value, null, "pasted log"));
$("log-file").addEventListener("change", (e) => e.target.files[0] && onLogFile(e.target.files[0]));
$("key-file").addEventListener("change", (e) => e.target.files[0] && onKeyFile(e.target.files[0]));
dropZone($("log-panel"), onLogFile);
dropZone($("key-panel"), onKeyFile);
$("verify-btn").addEventListener("click", run);
$("csv-btn").addEventListener("click", () => {
  try {
    download("verified-readings.csv", coldguardCsv(state.report), "text/csv");
  } catch (e) {
    $("status").textContent = e.message;
  }
});
$("json-btn").addEventListener("click", () => {
  const r = state.report;
  const plain = JSON.stringify(
    { ...r, devices: r.devices.map((d) => ({ label: d.label, key_id: d.keyId, records: d.records.length, last_digest: hex(d.records[d.records.length - 1].digest), gaps: d.gaps.map((g) => ({ after: [g.after.boot, g.after.seq], before: [g.before.boot, g.before.seq], missing: g.missing })) })) },
    null,
    2,
  );
  download("signedsense-report.json", plain, "application/json");
});
for (const b of document.querySelectorAll("[data-sample]")) {
  b.addEventListener("click", async () => {
    const [log, ring] = await Promise.all([
      fetch(`samples/${b.dataset.sample}.sslog`).then((r) => r.text()),
      fetch("samples/demo-keyring.json").then((r) => r.text()),
    ]);
    setLog(log, null, `${b.dataset.sample}.sslog`);
    if (!state.keys.length) await addKeysFrom(ring);
    await run();
  });
}
refresh();
