const assert = require('node:assert/strict');
const test = require('node:test');
const { loadConfig, DEFAULTS } = require('../src/config');

test('runtime configuration uses documented defaults and accepts valid overrides', () => {
  assert.deepEqual(loadConfig({}), DEFAULTS);
  assert.deepEqual(loadConfig({
    PORT: '8080',
    SCAN_REQUEST_LIMIT: '25',
    SCAN_REQUEST_WINDOW_MS: '30000',
    SCAN_MAX_CONCURRENT: '4',
    SCAN_DEADLINE_MS: '20000',
  }), {
    port: 8080,
    scanRequestLimit: 25,
    scanRequestWindowMs: 30_000,
    maxConcurrentScans: 4,
    scanDeadlineMs: 20_000,
  });
});

test('runtime configuration rejects non-integer and out-of-range values', () => {
  for (const environment of [
    { PORT: '0' },
    { PORT: '65536' },
    { SCAN_REQUEST_LIMIT: '1.5' },
    { SCAN_REQUEST_WINDOW_MS: '10' },
    { SCAN_MAX_CONCURRENT: '101' },
    { SCAN_DEADLINE_MS: '121000' },
  ]) {
    assert.throws(() => loadConfig(environment), /must be/);
  }
});
