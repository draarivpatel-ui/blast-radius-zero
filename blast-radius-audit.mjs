#!/usr/bin/env node
// BlastRadius Zero headless-Chromium audit. Serves the repo statically, loads
// it in headless Chrome at 1440x900 and 390x844, and verifies: zero console
// errors, zero uncaught exceptions, zero external network requests, no
// horizontal overflow, all four incident presets, the five guardrail chips,
// the six-row containment comparator, the propagation SVG, cascade-isolation
// margins, the dry-run text alternative, the self-test runner, checksummed
// brief exports, integrity verify + tamper replay, and the #brz= URL-hash
// bookmark round-trip. Numeric and text expectations are compared exactly;
// a truthy wrong value never counts as a pass.
// Zero dependencies: Node http server + native WebSocket (Node >=22).
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, readFileSync, existsSync, statSync, createReadStream } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, extname, normalize, resolve } from 'node:path';

const repo = resolve(process.argv[2] || '.');
if (!existsSync(join(repo, 'index.html'))) { console.error('no index.html in ' + repo); process.exit(2); }

const MIME = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.mjs': 'text/javascript', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.ico': 'image/x-icon', '.wav': 'audio/wav', '.mp3': 'audio/mpeg', '.mp4': 'video/mp4', '.wasm': 'application/wasm', '.ttf': 'font/ttf', '.woff': 'font/woff', '.woff2': 'font/woff2', '.md': 'text/plain', '.txt': 'text/plain' };

const server = createServer((req, res) => {
  let p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (p.endsWith('/')) p += 'index.html';
  const f = normalize(join(repo, p));
  if (!f.startsWith(repo) || !existsSync(f) || !statSync(f).isFile()) { res.writeHead(404); res.end('nf'); return; }
  res.writeHead(200, { 'Content-Type': MIME[extname(f).toLowerCase()] || 'application/octet-stream' });
  createReadStream(f).pipe(res);
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const port = server.address().port;
const ORIGIN = `http://127.0.0.1:${port}`;

const ud = mkdtempSync(join(tmpdir(), 'brz-chrome-'));
const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--mute-audio', '--no-first-run',
  '--disable-extensions', '--remote-debugging-port=0', `--user-data-dir=${ud}`, 'about:blank'], { stdio: 'ignore' });

const sleep = ms => new Promise(r => setTimeout(r, ms));
let cdpPort = 0;
for (let i = 0; i < 100; i++) {
  const f = join(ud, 'DevToolsActivePort');
  if (existsSync(f)) { cdpPort = Number(readFileSync(f, 'utf8').split('\n')[0]); if (cdpPort) break; }
  await sleep(100);
}
if (!cdpPort) { console.error('chrome CDP never came up'); chrome.kill('SIGKILL'); process.exit(2); }

const targets = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();
const page = targets.find(t => t.type === 'page');
const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });

let id = 0; const pend = new Map(); const events = [];
ws.onmessage = e => {
  const m = JSON.parse(e.data);
  if (m.id && pend.has(m.id)) { pend.get(m.id)(m); pend.delete(m.id); }
  else if (m.method) events.push(m);
};
const send = (method, params = {}) => new Promise(r => { const i = ++id; pend.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
const evalJs = async (expr) => {
  const res = await send('Runtime.evaluate', { expression: expr, returnByValue: true });
  if (res.result?.exceptionDetails) {
    const ex = res.result.exceptionDetails;
    errors.push('eval: ' + (ex.exception?.description || ex.text || 'unknown evaluation failure'));
    return null;
  }
  return res.result?.result?.value;
};

await send('Runtime.enable'); await send('Page.enable'); await send('Log.enable'); await send('Network.enable');

const results = [];
const check = (name, pass, detail = '') => { results.push({ name, pass: !!pass, detail: String(detail).slice(0, 200) }); };
const errors = [];
const external = [];
let navMark = 0;

function collectIssues(since) {
  for (const e of events.slice(since)) {
    if (e.method === 'Runtime.exceptionThrown') errors.push(`exception: ${JSON.stringify(e.params.exceptionDetails?.exception?.description || e.params.exceptionDetails?.text).slice(0, 300)}`);
    if (e.method === 'Runtime.consoleAPICalled' && e.params.type === 'error') errors.push(`console.error: ${(e.params.args || []).map(a => a.value ?? a.description ?? '').join(' ').slice(0, 300)}`);
    if (e.method === 'Log.entryAdded' && e.params.entry?.level === 'error' && e.params.entry?.source !== 'network') {
      // Chrome logs an info-level note that meta-delivered CSP cannot enforce
      // frame-ancestors. The CSP is shipped verbatim by design; this line is
      // a delivery note, not a page error.
      const txt = String(e.params.entry.text);
      if (!/frame-ancestors.*meta/.test(txt)) errors.push(`log: ${txt.slice(0, 300)}`);
    }
    if (e.method === 'Network.loadingFailed' && !/ERR_ABORTED|net::ERR_BLOCKED_BY_CLIENT/.test(e.params.errorText || '')) errors.push(`request failed: ${e.params.errorText}`);
    if (e.method === 'Network.requestWillBeSent') {
      const u = e.params.request?.url || '';
      if (!u.startsWith(ORIGIN) && !/^(data:|blob:|about:|devtools:|chrome:|chrome-untrusted:)/.test(u)) external.push(u);
    }
  }
}

async function nav(url) {
  const t0 = events.length;
  const lp = new Promise(r => { const h2 = setInterval(() => { if (events.slice(t0).some(e => e.method === 'Page.loadEventFired')) { clearInterval(h2); r(); } }, 50); setTimeout(() => { clearInterval(h2); r(); }, 15000); });
  await send('Page.navigate', { url });
  await lp; await sleep(1600);
  collectIssues(t0);
}

async function realClick(selector) {
  const box = await evalJs(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return null; el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); const vv = window.visualViewport || { scale: 1, offsetLeft: 0, offsetTop: 0 }; return JSON.stringify({x:r.left+r.width/2,y:r.top+r.height/2,s:vv.scale,ox:vv.offsetLeft,oy:vv.offsetTop}); })()`);
  if (!box) return false;
  const { x, y, s, ox, oy } = JSON.parse(box);
  // elementFromPoint takes layout coords; Input.dispatch* takes visual coords.
  const dx = (x - ox) * s, dy = (y - oy) * s;
  const hit = await evalJs(`(() => { const el = document.elementFromPoint(${x},${y}); return el ? (el.closest(${JSON.stringify(selector)}) !== null || el.id === ${JSON.stringify(selector.replace('#', ''))}) : false; })()`);
  if (!hit) return 'hit-miss';
  await send('Input.dispatchMouseEvent', { type: 'mousePressed', x: dx, y: dy, button: 'left', clickCount: 1 });
  await send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: dx, y: dy, button: 'left', clickCount: 1 });
  await sleep(140);
  return true;
}

// ---------- Desktop 1440x900 ----------
await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
await nav(`${ORIGIN}/`);
navMark = events.length;

const dMet = JSON.parse(await evalJs('JSON.stringify({sw:document.documentElement.scrollWidth,iw:window.innerWidth})') || '{}');
check('desktop: no horizontal overflow', dMet.sw <= dMet.iw, `${dMet.sw} vs ${dMet.iw}`);

check('lab module loaded with 4 presets and 5 guardrails',
  await evalJs('window.BlastRemediate && BlastRemediate.PRESETS.length === 4 && BlastRemediate.GUARD_IDS.length === 5'),
  await evalJs('window.BlastRemediate ? BlastRemediate.PRESETS.length + "/" + BlastRemediate.GUARD_IDS.length : "missing"'));

const presetChipCount = await evalJs("document.querySelectorAll('#labPresets .lab-chip').length");
check('preset chips render 4 buttons', presetChipCount === 4, presetChipCount);
const guardChipCount = await evalJs("document.querySelectorAll('#labGuards .lab-chip').length");
check('guardrail chips render 5 buttons', guardChipCount === 5, guardChipCount);
const comparatorRowCount = await evalJs("document.querySelectorAll('#labTableBody tr').length");
check('comparator renders 6 rows (baseline + 5)', comparatorRowCount === 6, comparatorRowCount);
check('svg graph is populated with nodes and edges', await evalJs("document.querySelectorAll('#labSvg .lab-node').length >= 11 && document.querySelectorAll('#labSvg .lab-edge').length >= 10"), await evalJs("document.querySelectorAll('#labSvg .lab-node').length + 'n/' + document.querySelectorAll('#labSvg .lab-edge').length + 'e'"));
check('brief digest renders a sha256 fingerprint', await evalJs("/^sha256 [0-9a-f]{64}$/.test(document.getElementById('briefDigest').textContent)"), await evalJs("document.getElementById('briefDigest').textContent.slice(0, 80)"));

// Exercise each incident preset via a real click; each must re-render the lab.
for (const pid of ['bucket-exposure', 'region-push', 'db-migration', 'iam-wildcard']) {
  const click = await realClick(`#labPresets [data-id="${pid}"]`);
  const applied = await evalJs(`document.querySelector('#labPresets [data-id="${pid}"]').getAttribute('aria-pressed')`);
  check(`desktop: preset ${pid} click lands and applies`, click === true && applied === 'true', `${click} pressed=${applied}`);
}
{
  const verdictText = await evalJs("document.querySelector('#labTableBody tr[data-id=baseline] .lab-verdict').textContent");
  check('comparator reflects iam-wildcard baseline verdict', verdictText === 'BLOCKED', verdictText);
}

// Exercise each guardrail chip via a real click.
for (const gid of ['canary-5', 'iam-boundary', 'approval-gate', 'slo-rollback', 'zero-blast']) {
  const click = await realClick(`#labGuards [data-id="${gid}"]`);
  const applied = await evalJs(`document.querySelector('#labGuards [data-id="${gid}"]').getAttribute('aria-pressed')`);
  const rowSel = await evalJs(`document.querySelector('#labTableBody tr[data-id="${gid}"]').classList.contains('is-selected')`);
  check(`desktop: guardrail ${gid} click selects chip and row`, click === true && applied === 'true' && rowSel, `${click} pressed=${applied} row=${rowSel}`);
}

// Cut-set highlight + reduction evidence on a guardrail that severs edges.
check('svg marks severed edges for the combined guardrail', await evalJs("document.querySelectorAll('#labSvg .lab-edge.is-cut').length >= 6"), await evalJs("document.querySelectorAll('#labSvg .lab-edge.is-cut').length + ' cut'"));
check('svg marks protected nodes green for the combined guardrail', await evalJs("document.querySelectorAll('#labSvg .lab-node.is-contained').length >= 1"), await evalJs("document.querySelectorAll('#labSvg .lab-node.is-contained').length + ' protected'"));
check('lab note narrates severed edges', await evalJs("/severs|baseline/i.test(document.getElementById('labNote').textContent)"), await evalJs("document.getElementById('labNote').textContent.slice(0, 90)"));
check('min-cut recommendations rendered', await evalJs("document.querySelectorAll('#labCuts .lab-cut').length >= 1"), await evalJs("document.querySelectorAll('#labCuts .lab-cut').length"));
check('cascade isolation margins render one row per crown jewel', await evalJs("(() => { const rows = document.querySelectorAll('#labDetail .margin-row').length; const crowns = BlastRemediate.compare('iam-wildcard').rows['zero-blast'].crownTotal; return rows === crowns && rows > 0; })()"), await evalJs("document.querySelectorAll('#labDetail .margin-row').length"));
const marginPresetClick = await realClick('#labPresets [data-id="db-migration"]');
const marginGuardClick = await realClick('#labGuards [data-id="slo-rollback"]');
const marginExact = await evalJs("(() => { const expected = { secrets: '1 edge to isolate (guardrail-severable only)', pdata: '3 edges to isolate (guardrail-severable only)', storage: '3 edges to isolate (guardrail-severable only)' }; const rows = [...document.querySelectorAll('#labDetail .margin-row')].map(row => ({ target: row.querySelector('.margin-target')?.textContent, cost: row.querySelector('.margin-cost')?.textContent })); return { pass: rows.length === 3 && rows.every(row => row.cost === expected[row.target]), detail: rows.map(row => row.target + ':' + row.cost).join(' | ') }; })()");
check('cascade margins name exact isolation costs', marginPresetClick === true && marginGuardClick === true && marginExact?.pass === true, marginExact?.detail);
await realClick('#labPresets [data-id="iam-wildcard"]');
await realClick('#labGuards [data-id="zero-blast"]');
check('dry-run chart has a text table with one gate row', await evalJs("document.querySelectorAll('#dryRunTableBody tr').length >= 10 && document.querySelectorAll('#dryRunTableBody tr.is-gate').length === 1"), await evalJs("document.querySelectorAll('#dryRunTableBody tr').length + ' rows'"));
check('dry-run canvas exposes an image role and numeric description', await evalJs("document.getElementById('dryRunCanvas').getAttribute('role') === 'img' && document.getElementById('dryRunCanvas').getAttribute('aria-describedby') === 'dryrun-stats'"), await evalJs("document.getElementById('dryRunCanvas').getAttribute('role')"));

// Checksummed exports evaluated live in the page.
check('JSON brief verifies intact in page', await evalJs("BlastRemediate.verifyBrief(BlastRemediate.briefPayload('iam-wildcard','zero-blast','t')).intact"), '');
check('CSV brief carries integrity meta and 6 rows', await evalJs("(() => { const c = BlastRemediate.briefCsv('iam-wildcard','zero-blast','t'); return /^# integrity sha256 [0-9a-f]{64}/m.test(c) && c.trim().split(/\\r?\\n/).filter(l=>!l.startsWith('#')).length === 7; })()"), '');
check('Markdown brief declares the digest is not a signature', await evalJs("/not a signature/i.test(BlastRemediate.briefMarkdown('iam-wildcard','zero-blast','t'))"), '');
const dlOk = await evalJs("(() => { const fired = []; const orig = HTMLAnchorElement.prototype.click; HTMLAnchorElement.prototype.click = function(){ fired.push(this.download || ''); }; try { document.getElementById('btnBriefJson').click(); document.getElementById('btnBriefCsv').click(); document.getElementById('btnBriefMd').click(); } finally { HTMLAnchorElement.prototype.click = orig; } return fired; })()");
const dlPass = Array.isArray(dlOk) && dlOk.length === 3 && ['json', 'csv', 'md'].every(ext => dlOk.some(name => String(name).endsWith('.' + ext)));
check('JSON/CSV/MD brief buttons all trigger downloads', dlPass, Array.isArray(dlOk) ? dlOk.join(' | ') : dlOk);

// In-page verify + tamper replay via real clicks.
const vb = await realClick('#btnBriefVerify');
check('desktop: verify-integrity click lands', vb === true, vb);
check('verify reports intact with recomputed digest', await evalJs("/Verified intact/i.test(document.getElementById('briefVerifyOut').textContent)"), await evalJs("document.getElementById('briefVerifyOut').textContent.slice(0, 110)"));
const tb = await realClick('#btnBriefTamper');
check('desktop: tamper-test click lands', tb === true, tb);
check('tamper test detects the edited copy', await evalJs("/Tamper test passed/i.test(document.getElementById('briefVerifyOut').textContent)"), await evalJs("document.getElementById('briefVerifyOut').textContent.slice(0, 120)"));

// URL-hash bookmark round-trip.
const bk = await realClick('#btnBookmark');
check('desktop: bookmark click lands', bk === true, bk);
const hashNow = await evalJs('location.hash');
check('bookmark writes a #brz= hash', typeof hashNow === 'string' && /^#brz=[A-Za-z0-9\-_=]+\.[0-9a-f]{10}$/.test(hashNow), hashNow.slice(0, 40));
await nav(`${ORIGIN}/${hashNow}`);
{
  const pressed = await evalJs("document.querySelector('#labGuards [data-id=zero-blast]').getAttribute('aria-pressed')");
  check('bookmark reload decodes the same guardrail', pressed === 'true', pressed);
}

// A tampered bookmark is rejected and the app still boots.
await nav(`${ORIGIN}/#brz=AAAA.0000000000`);
check('invalid bookmark rejected, app boots with defaults', await evalJs("document.querySelector('#labGuards [data-id=zero-blast]').getAttribute('aria-pressed') === 'true' && document.querySelectorAll('#labTableBody tr').length === 6"), '');

// Self-test runner via real click.
await nav(`${ORIGIN}/`);
const st = await realClick('#btnSelfTests');
check('desktop: Run Self-Tests click lands', st === true, st);
await sleep(500);
const selfState = JSON.parse(await evalJs("(() => { const text = document.getElementById('selfTestCount').textContent; const parts = text.split('/'); return JSON.stringify({ text, pass: Number(parts[0]), total: Number((parts[1] || '').split(' ')[0]), marks: document.querySelectorAll('#selfTestList .selftest-mark.pass').length }); })()") || '{}');
check('self-tests report every check passing', selfState.total >= 20 && selfState.pass === selfState.total, selfState.text);
check('self-test list renders one pass mark per check', selfState.marks === selfState.total && selfState.total >= 20, selfState.marks);

// ---------- Mobile 390x844 ----------
await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
await nav(`${ORIGIN}/`);
const mMet = JSON.parse(await evalJs('JSON.stringify({sw:document.documentElement.scrollWidth,iw:window.innerWidth})') || '{}');
check('mobile: no horizontal overflow', mMet.sw <= mMet.iw, `${mMet.sw} vs ${mMet.iw}`);
{
  const rowCount = await evalJs("document.querySelectorAll('#labTableBody tr').length");
  check('mobile: comparator table present with 6 rows', rowCount === 6, rowCount);
}
check('mobile: svg graph present', await evalJs("document.querySelectorAll('#labSvg .lab-node').length >= 11"), '');
const mPreset = await realClick('#labPresets [data-id="region-push"]');
check('mobile: preset click lands', mPreset === true, mPreset);
{
  const pressed = await evalJs("document.querySelector('#labPresets [data-id=region-push]').getAttribute('aria-pressed')");
  check('mobile: preset applies', pressed === 'true', pressed);
}
const mGuard = await realClick('#labGuards [data-id="iam-boundary"]');
check('mobile: guardrail click lands and applies', mGuard === true && await evalJs("document.querySelector('#labGuards [data-id=iam-boundary]').getAttribute('aria-pressed')") === 'true', mGuard);
const mSt = await realClick('#btnSelfTests');
check('mobile: Run Self-Tests click lands', mSt === true, mSt);
await sleep(500);
const mobileSelf = JSON.parse(await evalJs("(() => { const text = document.getElementById('selfTestCount').textContent; const parts = text.split('/'); return JSON.stringify({ text, pass: Number(parts[0]), total: Number((parts[1] || '').split(' ')[0]) }); })()") || '{}');
check('mobile: self-tests report every check passing', mobileSelf.total >= 20 && mobileSelf.pass === mobileSelf.total, mobileSelf.text);
const mVb = await realClick('#btnBriefVerify');
check('mobile: verify click lands and reports intact', mVb === true && /Verified intact/i.test(await evalJs("document.getElementById('briefVerifyOut').textContent")), mVb);

collectIssues(navMark);
check('zero console errors', errors.filter(e => e.startsWith('console.error')).length === 0, errors.filter(e => e.startsWith('console.error')).join('; '));
check('zero uncaught exceptions', errors.filter(e => e.startsWith('exception')).length === 0, errors.filter(e => e.startsWith('exception')).join('; '));
check('zero page-level errors', errors.filter(e => !e.startsWith('console.error') && !e.startsWith('exception')).length === 0, errors.join('; '));
check('zero external network requests', external.length === 0, external.join('; '));

const pass = results.every(r => r.pass);
const verdict = { pass, checks: results.length, passed: results.filter(r => r.pass).length, results, errors, external };
console.log(JSON.stringify(verdict, null, 1));

try { ws.close(); } catch {}
chrome.kill('SIGKILL');
server.close();
try { rmSync(ud, { recursive: true, force: true }); } catch {}
process.exit(pass ? 0 : 1);
