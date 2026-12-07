const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const html = fs.readFileSync(path.join(__dirname, '../../public/index.html'), 'utf8');
const css = fs.readFileSync(path.join(__dirname, '../../public/styles.css'), 'utf8');

test('scan history scroller is keyboard-focusable and has an accessible label', () => {
  const container = html.match(/<div class="table-container"[^>]*>/)?.[0];

  assert.ok(container, 'the scan history table container should exist');
  assert.match(container, /role="region"/);
  assert.match(container, /aria-label="[^"]+"/);
  assert.match(container, /tabindex="0"/);
});

test('scan history scroller has a visible keyboard focus indicator', () => {
  assert.match(css, /\.table-container:focus-visible\s*\{[^}]*outline:\s*3px solid #1D4ED8/s);
  assert.match(css, /\.table-container:focus-visible\s*\{[^}]*outline-offset:\s*3px/s);
});

test('forms have explicit labels, and changing UI messages are exposed as live status text', () => {
  assert.match(html, /<label for="target-url">Website URL<\/label>/);
  assert.match(html, /<label for="authorization-confirmation">I confirm/);
  for (const id of ['scan-state', 'dashboard-stats-state', 'scan-details-empty', 'findings-empty', 'page-status']) {
    const element = html.match(new RegExp(`<[^>]+id="${id}"[^>]*>`))?.[0];
    assert.ok(element, `expected element #${id}`);
    assert.match(element, /aria-live="polite"/);
  }
  assert.match(html, /<nav id="main-navigation" aria-label="Main navigation">/);
  assert.equal((html.match(/<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">/g) || []).length, 4);
  assert.doesNotMatch(html, /id="sidebar-toggle"/);
  for (const [fragment, label] of [['overview', 'Dashboard'], ['new-scan', 'New Scan'], ['scan-history', 'Scan History'], ['scan-details', 'Scan Details']]) {
    assert.match(html, new RegExp(`<a href="#${fragment}"[^>]*>[\\s\\S]*?<span class="nav-label">${label}<\\/span>`));
  }
  for (const severity of ['critical', 'high', 'medium', 'low', 'info']) {
    assert.match(html, new RegExp(`id="${severity}-severity-bar"[^>]*role="progressbar"[^>]*aria-label="[^"]+"`));
  }
  assert.match(html, /<button id="previous-page" type="button"/);
  assert.match(html, /<button id="next-page" type="button"/);
});

test('stylesheet includes reduced-motion support and readable text colors on dashboard panels', () => {
  assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);
  assert.match(css, /color-scheme:\s*light/);
  assert.doesNotMatch(css, /(?:linear|radial)-gradient\s*\(/);

  function relativeLuminance(hexColor) {
    const channels = hexColor.match(/[a-f\d]{2}/gi).map((channel) => parseInt(channel, 16) / 255);
    const linear = channels.map((channel) => (channel <= 0.04045
      ? channel / 12.92
      : ((channel + 0.055) / 1.055) ** 2.4));
    return (0.2126 * linear[0]) + (0.7152 * linear[1]) + (0.0722 * linear[2]);
  }

  function contrastRatio(foreground, background) {
    const foregroundLuminance = relativeLuminance(foreground);
    const backgroundLuminance = relativeLuminance(background);
    return (Math.max(foregroundLuminance, backgroundLuminance) + 0.05)
      / (Math.min(foregroundLuminance, backgroundLuminance) + 0.05);
  }

  const requiredTextPairs = [
    ['#172033', '#F5F7FA'], // Main text on page.
    ['#172033', '#FFFFFF'], // Main text on cards.
    ['#64748B', '#FFFFFF'], // Secondary text on cards.
    ['#475569', '#FFFFFF'], // Strong secondary text on cards.
    ['#64748B', '#FFFFFF'], // URL placeholder on input.
    ['#FFFFFF', '#2563EB'], // Primary button text.
    ['#991B1B', '#FEF2F2'], // Critical badge text.
    ['#9A3412', '#FFF7ED'], // High badge text.
    ['#854D0E', '#FEFCE8'], // Medium badge text.
    ['#166534', '#F0FDF4'], // Low badge text.
  ];
  requiredTextPairs.forEach(([foreground, background]) => {
    assert.ok(contrastRatio(foreground, background) >= 4.5,
      `${foreground} on ${background} should meet 4.5:1 contrast`);
  });

  assert.match(css, /--canvas:\s*#F5F7FA/);
  assert.match(css, /--blue:\s*#2563EB/);
  assert.match(css, /--critical:\s*#DC2626/);
  assert.match(css, /--high:\s*#EA580C/);
  assert.match(css, /--medium:\s*#CA8A04/);
  assert.match(css, /--low:\s*#16A34A/);
});
