const assert = require('node:assert/strict');
const test = require('node:test');
const { validateTarget, isForbiddenAddress } = require('../../src/scanner/target-validator');

const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];

test('requires explicit authorization and accepts a valid public target', async () => {
  await assert.rejects(validateTarget('https://example.test'), { code: 'AUTHORIZATION_REQUIRED' });
  const result = await validateTarget('https://example.test/path', { authorized: true, lookup: publicLookup });
  assert.equal(result.selectedAddress.address, '93.184.216.34');
  assert.equal(result.hostname, 'example.test');
});

test('rejects malformed URLs, credentials, localhost, and unsupported ports', async () => {
  const options = { authorized: true, lookup: publicLookup };
  await assert.rejects(validateTarget('not a URL', options), { code: 'INVALID_TARGET' });
  await assert.rejects(validateTarget('https://user:pass@example.test', options), { code: 'INVALID_TARGET' });
  await assert.rejects(validateTarget('http://localhost', options), { code: 'UNSAFE_TARGET' });
  await assert.rejects(validateTarget('https://example.test:8443', options), { code: 'UNSUPPORTED_PORT' });
});

test('rejects mixed public and private DNS responses as a whole', async () => {
  const lookup = async () => [
    { address: '93.184.216.34', family: 4 },
    { address: '10.0.0.7', family: 4 },
  ];
  await assert.rejects(validateTarget('https://example.test', { authorized: true, lookup }), { code: 'UNSAFE_TARGET' });
});

test('rejects empty and malformed DNS responses', async () => {
  await assert.rejects(validateTarget('https://example.test', {
    authorized: true,
    lookup: async () => [],
  }), { code: 'DNS_RESOLUTION_FAILED' });
  await assert.rejects(validateTarget('https://example.test', {
    authorized: true,
    lookup: async () => [{ address: 'not-an-ip', family: 4 }],
  }), { code: 'DNS_RESOLUTION_FAILED' });
});

test('returns a controlled timeout when DNS lookup does not settle', async () => {
  await assert.rejects(validateTarget('https://example.test', {
    authorized: true,
    timeoutMs: 10,
    lookup: () => new Promise(() => {}),
  }), { code: 'REQUEST_TIMEOUT' });
});

test('rejects restricted IPv4, IPv6, and IPv4-mapped IPv6 addresses', () => {
  for (const address of ['127.0.0.1', '10.2.3.4', '169.254.1.2', '224.0.0.1', '192.0.2.4']) {
    assert.ok(isForbiddenAddress(address, { productionMode: true }), `${address} should be rejected`);
  }
  for (const address of ['::1', '::', 'fc00::1', 'fe80::1', 'ff02::1', '2001:db8::1', '::ffff:10.0.0.1']) {
    assert.ok(isForbiddenAddress(address, { productionMode: true }), `${address} should be rejected`);
  }
  assert.equal(isForbiddenAddress('2606:4700:4700::1111', { productionMode: true }), null);
});

test('directly rejects IPv4-mapped IPv6 loopback addresses', async () => {
  await assert.rejects(validateTarget('https://[::ffff:127.0.0.1]', { authorized: true }), { code: 'UNSAFE_TARGET' });
});
