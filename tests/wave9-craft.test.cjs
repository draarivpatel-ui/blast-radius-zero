const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const css = fs.readFileSync(path.join(root, 'styles.css'), 'utf8');
const app = fs.readFileSync(path.join(root, 'js', 'app.js'), 'utf8');

test('wave9 craft: meta CSP omits directives that browsers ignore with console errors', () => {
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/);
  assert.ok(csp, 'meta CSP exists');
  assert.doesNotMatch(csp[1], /frame-ancestors/);
});

test('wave9 craft: diff table rows expose cells to assistive technology', () => {
  assert.match(app, /for \(const cell of row\.children\) cell\.setAttribute\("role", "cell"\)/);
});

test('wave9 craft: mobile controls use at least 44px touch targets', () => {
  assert.match(css, /@media \(max-width: 640px\)[\s\S]*?button \{\s*min-height: 44px/);
  assert.match(css, /\.policy-toggle,[\s\S]*?min-height: 44px/);
  assert.match(css, /\.segmented button[\s\S]*?min-height: 44px/);
});

test('wave9 craft: tablet header wraps instead of overflowing', () => {
  assert.match(css, /@media \(max-width: 1080px\) \{[\s\S]*?\.topbar \{ flex-wrap: wrap; \}/);
});

test('wave9 craft: print stylesheet hides app controls and forces readable light output', () => {
  const print = css.match(/@media print \{[\s\S]*$/)?.[0] || '';
  assert.ok(print.length > 500);
  assert.match(print, /@page/);
  assert.match(print, /:root/);
  assert.match(print, /button, input, textarea, select, summary/);
  assert.match(print, /\.console-controls/);
  assert.match(print, /#manifestPanel/);
});

test('wave9 craft: the editor keeps a direct visible focus ring', () => {
  assert.match(css, /\.proposal-editor:focus-visible \{ outline: 2px solid var\(--accent-2\)/);
});

test('wave9 craft: SVG nodes expose matching names and direct focus rings', () => {
  assert.match(app, /escapeHtml\(truncate\(n\.sub, 19\)\).*escapeHtml\(stateText\)/);
  assert.doesNotMatch(css, /\.topo-node \{ cursor: pointer; outline: none/);
  assert.match(css, /\.topo-node:focus-visible \{ outline: 2px solid/);
});

test('wave9 craft: mobile composer containment and disclosure controls reach 44px', () => {
  assert.match(css, /\.scenario-custom,[\s\S]*?min-height: 44px/);
  assert.match(css, /summary \{[\s\S]*?min-height: 44px/);
});

test('wave9 craft: scrollable log and diff regions are keyboard focusable', () => {
  assert.match(html, /id="logLines" tabindex="0"/);
  assert.match(html, /id="diffView" tabindex="0"/);
});
