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
  assert.match(css, /\.table-container:focus-visible\s*\{[^}]*outline:\s*3px solid var\(--cyan-light\)/s);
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
  assert.match(html, /<nav aria-label="Main navigation">/);
  assert.match(html, /<button id="previous-page" type="button"/);
  assert.match(html, /<button id="next-page" type="button"/);
});

test('stylesheet includes reduced-motion support and readable text colors on dashboard panels', () => {
  assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);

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
    ['#f4f7fb', '#0b1120'], // Main text on page.
    ['#f4f7fb', '#172033'], // Main text on cards.
    ['#a5afc0', '#172033'], // Muted text on cards.
    ['#c1cad7', '#172033'], // Secondary text on cards.
    ['#7f8ca0', '#0b1120'], // URL placeholder on input.
    ['#06b6d4', '#06202a'], // Primary button and text.
  ];
  requiredTextPairs.forEach(([foreground, background]) => {
    assert.ok(contrastRatio(foreground, background) >= 4.5,
      `${foreground} on ${background} should meet 4.5:1 contrast`);
  });
});
