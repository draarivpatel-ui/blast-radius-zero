"use strict";
// Wave 6: regression tests for the Pass-2 delegated adversarial findings.
// Each test pins one reproduced defect from the SWE-2 Flash export/XSS/a11y
// lane, so the same hole cannot silently reopen.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const vm = require("node:vm");

const ROOT = path.join(__dirname, "..");
const read = rel => fs.readFileSync(path.join(ROOT, rel), "utf8");
const T = require("../js/telemetry.js");
const S = require("../js/shortcuts.js");
const ctx = { window: {} };
vm.createContext(ctx);
for (const rel of ["js/policy-engine.js", "js/scenarios.js"]) vm.runInContext(read(rel), ctx);
const P = ctx.window.BlastPolicy;
const appJs = read("js/app.js");
const html = read("index.html");

function buildCsvFor(analysis, currentScenario) {
  const fnSrc = appJs.slice(appJs.indexOf("function buildCsv"), appJs.indexOf("function buildSarif"));
  return vm.runInNewContext(`(${fnSrc})()`, {
    window: { BlastTelemetry: T, BlastPolicy: P }, analysis, currentScenario, JSON, Math,
  });
}
function buildSarifFor(analysis, currentScenario) {
  const fnSrc = appJs.slice(appJs.indexOf("function buildSarif"), appJs.indexOf("function buildMarkdown"));
  return vm.runInNewContext(`(${fnSrc})()`, {
    window: { BlastTelemetry: T, BlastPolicy: P }, analysis, currentScenario, JSON, Math, Date, Map, Set,
  });
}

/* ---- B1: csvCell OWASP coverage (reproduced: LF/fullwidth/unicode escapes) -- */

test("W6 01: csvCell neutralizes every OWASP trigger shape the lane found", () => {
  const vectors = [
    "\n=1+1", "\r\n=cmd|' /c calc'!A0", "＝1+1", "＋1+1", "－2+3+cmd",
    "＠SUM(1+9)*cmd", "\v=1+1", "\f=1+1", " =1+1", " =1+1",
    "　=1+1", "﻿=1+1", "​=1+1", "\x00=1+1", "\t=1+1",
    "-2+3+cmd|'/c calc'!A0", "@SUM(1+9)*cmd|' /c calc'!A0",
    "=HYPERLINK(\"https://x\",\"click\")",
  ];
  for (const v of vectors) {
    const cell = T.csvCell(v);
    const raw = cell.startsWith('"') ? cell.slice(1, -1).replace(/""/g, '"') : cell;
    assert.equal(raw.charAt(0), "'", `unneutralized ${JSON.stringify(v)} -> ${JSON.stringify(cell)}`);
  }
});

test("W6 02: csvCell still leaves ordinary text and numbers untouched", () => {
  for (const v of ["text", "POL-01", "3.14", "a b", "", "ok - fine", "a+b mid"]) {
    assert.equal(T.csvCell(v), String(v), JSON.stringify(v));
  }
});

test("W6 03: a finding whose snippet starts with a trigger stays inert in CSV", () => {
  const analysis = P.analyze('DROP TABLE audit;\ncount = "=rm -rf"');
  const csv = buildCsvFor(analysis, { id: "gpu-loop" });
  const rows = csv.split(/\r\n/).filter(Boolean);
  for (const row of rows.slice(4)) {
    // No unquoted cell may begin with a formula trigger.
    for (const cell of row.split(/,(?=(?:[^"]|"[^"]*")*$)/)) {
      const unq = cell.startsWith('"') ? cell.slice(1, -1).replace(/""/g, '"') : cell;
      assert.equal(/^[=+\-@]/.test(unq), false, `live cell ${JSON.stringify(cell)}`);
    }
  }
});

/* ---- B2/B9: CSV comments are single cells; CSV is fingerprinted ---------- */

test("W6 04: CSV comment lines are comma-free single-cell rows", () => {
  const csv = buildCsvFor(P.analyze("DROP TABLE x;"), { id: "gpu-loop" });
  const rows = csv.split(/\r\n/).filter(Boolean);
  for (const row of rows.slice(0, 3)) {
    assert.equal(row.startsWith("#"), true, `not a comment row: ${row}`);
    assert.equal(row.includes(","), false, `comma inside comment row: ${row}`);
  }
});

test("W6 05: CSV carries a sha256 line that verifies the whole table", () => {
  const csv = buildCsvFor(P.analyze("DROP TABLE x;\niam:*"), { id: "gpu-loop" });
  const m = csv.match(/^# integrity sha256 ([0-9a-f]{64}) covers every line below;.*$/m);
  assert.ok(m, "integrity line missing");
  const body = csv.slice(csv.indexOf("rule,policy"));
  assert.equal(m[1], crypto.createHash("sha256").update(body, "utf8").digest("hex"));
  const tampered = body.replace(/DROP/, "SELECT");
  assert.notEqual(m[1], crypto.createHash("sha256").update(tampered, "utf8").digest("hex"));
});

test("W6 06: SARIF now carries a verifiable sha256 integrity block", () => {
  const sarif = buildSarifFor(P.analyze("DROP TABLE x;\niam:*"), null);
  const integ = sarif.runs[0].properties.integrity;
  assert.equal(integ.algo, "sha256");
  assert.equal(integ.signed, false);
  const copy = JSON.parse(JSON.stringify(sarif));
  delete copy.runs[0].properties.integrity;
  const ref = crypto.createHash("sha256").update(T.stableStringify(copy), "utf8").digest("hex");
  assert.equal(integ.digest, ref, "sarif digest does not verify");
  assert.ok(/not a signature/i.test(integ.note));
});

/* ---- B3: aria-keyshortcuts must not advertise dead keys ------------------ */

test("W6 07: turning shortcuts off removes every aria-keyshortcuts hint", () => {
  assert.ok(appJs.includes('removeAttribute("aria-keyshortcuts")'),
    "toggle-off path must strip hints");
  const fnSrc = appJs.slice(appJs.indexOf("function applyKeyHints"), appJs.indexOf("function syncShortcutToggle"));
  assert.ok(fnSrc.includes("shortcutsOn"), "hint sync must read the toggle state");
  assert.ok(appJs.indexOf("applyKeyHints();") > appJs.indexOf("function syncShortcutToggle"),
    "syncShortcutToggle must call applyKeyHints");
});

/* ---- B4: the aria-modal dialog traps Tab ---------------------------------- */

test("W6 08: the audit modal keeps Tab focus inside while open", () => {
  const handler = appJs.slice(appJs.indexOf('if (e.key !== "Tab"'), appJs.indexOf('if (e.key !== "Tab"') + 800);
  assert.ok(handler.includes('classList.contains("open")'), "tab trap only while open");
  assert.ok(handler.includes("backdrop.contains(active)"), "focus-outside check");
  assert.ok(handler.includes("first.focus()") && handler.includes("last.focus()"), "wrap-around both ways");
  assert.ok(handler.includes("e.preventDefault()"), "native tab stopped");
});

/* ---- B6: IME composition must not fire shortcuts -------------------------- */

test("W6 09: isComposing suppresses every shortcut", () => {
  for (const k of ["c", "e", "r", "1", "5"]) {
    assert.equal(S.actionForKey({ key: k, isComposing: true }), null, k);
  }
  assert.equal(S.actionForKey({ key: "c", isComposing: false }), "contain");
});

/* ---- B7: stableStringify honors toJSON (dates fingerprint distinctly) ----- */

test("W6 10: stableStringify serializes toJSON objects like JSON.stringify", () => {
  const d1 = new Date("2026-01-01T00:00:00Z"), d2 = new Date("2026-06-30T00:00:00Z");
  assert.equal(T.stableStringify({ at: d1 }), JSON.stringify({ at: d1 }));
  assert.notEqual(T.stableStringify({ at: d1 }), T.stableStringify({ at: d2 }),
    "two different dates must not canonicalize identically");
  assert.equal(T.stableStringify({ n: new Date("2026-01-01") }), T.stableStringify({ n: new Date("2026-01-01") }));
});

/* ------------------------------ honesty pins ------------------------------ */

test("W6 11: every export surface repeats the unsigned note", () => {
  const payload = appJs.slice(appJs.indexOf("signature: { algo"), appJs.indexOf("signature: { algo") + 500);
  assert.ok(/not signatures/i.test(payload));
  assert.ok(appJs.indexOf("signed: false") > -1, "payload unsigned flag");
  assert.ok(/not a signature/i.test(appJs.slice(appJs.indexOf("payload.integrity"), appJs.indexOf("payload.integrity") + 500)),
    "integrity note");
  const csvFn = appJs.slice(appJs.indexOf("function buildCsv"), appJs.indexOf("function buildSarif"));
  assert.ok(/unsigned/i.test(csvFn), "csv header marks unsigned");
});
