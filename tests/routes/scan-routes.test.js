const assert = require('node:assert/strict');
const http = require('node:http');
const test = require('node:test');

const exportedApp = require('../../src/server');
const { ScanServiceError } = require('../../src/services/scan-service');
const { ScannerError } = require('../../src/scanner/errors');
const { createScanLimiter } = require('../../src/middleware/scan-limiter');

const createApp = exportedApp.createApp;

function makeScan(id = 7) {
  return {
    id,
    target: 'https://example.test',
    scan_type: 'website',
    status: 'completed',
    created_at: '2026-11-05T12:00:00.000Z',
    completed_at: '2026-11-05T12:01:00.000Z',
    findings: [makeFinding(id)],
    headers: { 'set-cookie': ['sid=private-cookie'] },
    response_body: 'private response content',
  };
}

function makeFinding(scanId = 7) {
  return {
    id: 11,
    scan_id: scanId,
    rule_id: 'WEB-CSP',
    title: 'Content Security Policy is missing',
    description: 'The response does not define a content policy.',
    severity: 'medium',
    evidence: 'Content-Security-Policy is absent.',
    recommendation: 'Add a content policy.',
    status: 'open',
    created_at: '2026-11-05T12:00:00.000Z',
    updated_at: '2026-11-05T12:00:00.000Z',
    cookie_value: 'private-cookie',
  };
}

function makeDependencies(overrides = {}) {
  const calls = { runScan: [], getScanResults: [], retrieveScans: [] };
  const scanService = {
    async runScan(input) {
      calls.runScan.push(input);
      if (overrides.runScan) return overrides.runScan(input);
      return makeScan();
    },
    getScanResults(id) {
      calls.getScanResults.push(id);
      if (overrides.getScanResults) return overrides.getScanResults(id);
      return id === 7 ? makeScan(id) : null;
    },
  };
  const repositories = {
    retrieveScans(options) {
      calls.retrieveScans.push(options);
      if (overrides.retrieveScans) return overrides.retrieveScans(options);
      return [makeScan()];
    },
  };
  return { calls, scanService, repositories };
}

async function startApi(t, overrides = {}) {
  const dependencies = makeDependencies(overrides);
  const app = createApp({
    scanService: dependencies.scanService,
    repositories: dependencies.repositories,
    scanLimiter: overrides.scanLimiter,
  });
  const server = app.listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await new Promise((resolve) => server.once('listening', resolve));
  return { ...dependencies, server };
}

function request(server, { method = 'GET', path = '/', body, headers = {} } = {}) {
  const address = server.address();
  const requestHeaders = { ...headers };
  if (body !== undefined && !requestHeaders['content-type']) {
    requestHeaders['content-type'] = 'application/json';
  }
  if (body !== undefined && !requestHeaders['content-length']) {
    requestHeaders['content-length'] = Buffer.byteLength(body);
  }

  return new Promise((resolve, reject) => {
    const outgoing = http.request({
      hostname: '127.0.0.1',
      port: address.port,
      path,
      method,
      headers: requestHeaders,
    }, (response) => {
      let responseBody = '';
      response.setEncoding('utf8');
      response.on('data', (chunk) => { responseBody += chunk; });
      response.on('end', () => {
        let json;
        try {
          json = JSON.parse(responseBody);
        } catch (error) {
          reject(error);
          return;
        }
        resolve({ statusCode: response.statusCode, headers: response.headers, body: json });
      });
    });
    outgoing.on('error', reject);
    if (body !== undefined) outgoing.write(body);
    outgoing.end();
  });
}

function jsonBody(value) {
  return JSON.stringify(value);
}

test('POST /api/scans creates a persisted scan and returns a consistent response', async (t) => {
  const { server, calls } = await startApi(t);
  const response = await request(server, {
    method: 'POST',
    path: '/api/scans',
    body: jsonBody({ target: 'https://example.test/path?key=private', authorized: true }),
  });

  assert.equal(response.statusCode, 201);
  assert.equal(response.body.success, true);
  assert.equal(response.body.data.scan.id, 7);
  assert.equal(response.body.data.scan.findings.length, 1);
  assert.deepEqual(calls.runScan, [{ target: 'https://example.test/path?key=private', authorized: true }]);
  const serialized = JSON.stringify(response.body);
  assert.equal(serialized.includes('private-cookie'), false);
  assert.equal(serialized.includes('private response content'), false);
  assert.equal(Object.hasOwn(response.body.data.scan, 'headers'), false);
});

test('POST /api/scans rejects missing target, incorrect field types, missing authorization, and unexpected fields', async (t) => {
  const { server, calls } = await startApi(t);
  const invalidBodies = [
    { authorized: true },
    { target: 123, authorized: true },
    { target: 'https://example.test', authorized: 'true' },
    { target: 'https://example.test' },
    { target: 'https://example.test', authorized: true, extra: 'no' },
  ];

  for (const body of invalidBodies) {
    const response = await request(server, { method: 'POST', path: '/api/scans', body: jsonBody(body) });
    assert.equal(response.statusCode, 400);
    assert.equal(response.body.success, false);
    assert.equal(typeof response.body.error.code, 'string');
    assert.equal(typeof response.body.error.message, 'string');
  }
  assert.equal(calls.runScan.length, 0);
});

test('POST /api/scans distinguishes invalid targets and includes a safe failed scan ID', async (t) => {
  const invalidTargetError = new ScanServiceError('SCAN_FAILED', 'internal detail', {
    scanId: 42,
    cause: new ScannerError('UNSAFE_TARGET', 'unsafe internal detail'),
  });
  const { server, calls } = await startApi(t, {
    runScan: async () => { throw invalidTargetError; },
  });

  const response = await request(server, {
    method: 'POST',
    path: '/api/scans',
    body: jsonBody({ target: 'http://127.0.0.1', authorized: true }),
  });

  assert.equal(response.statusCode, 400);
  assert.equal(response.body.error.scan_id, 42);
  assert.equal(response.body.error.code, 'UNSAFE_TARGET');
  assert.equal(JSON.stringify(response.body).includes('internal detail'), false);
  assert.equal(calls.runScan.length, 1);
});

test('POST /api/scans uses a stable error code for malformed target URLs', async (t) => {
  const { server } = await startApi(t, {
    runScan: async () => {
      throw new ScanServiceError('INVALID_TARGET', 'private parser detail', {
        cause: new TypeError('private URL parser detail'),
      });
    },
  });

  const response = await request(server, {
    method: 'POST',
    path: '/api/scans',
    body: jsonBody({ target: 'not a URL', authorized: true }),
  });

  assert.equal(response.statusCode, 400);
  assert.equal(response.body.error.code, 'INVALID_TARGET');
  assert.equal(JSON.stringify(response.body).includes('private'), false);
});

test('POST /api/scans returns 502 or 504 for upstream failures without exposing details', async (t) => {
  const { server } = await startApi(t, {
    runScan: async () => {
      throw new ScanServiceError('SCAN_FAILED', 'secret stack or database path', {
        scanId: 43,
        cause: new ScannerError('NETWORK_ERROR', 'secret network detail'),
      });
    },
  });
  const response = await request(server, {
    method: 'POST',
    path: '/api/scans',
    body: jsonBody({ target: 'https://example.test', authorized: true }),
  });

  assert.equal(response.statusCode, 502);
  assert.equal(response.body.error.scan_id, 43);
  const text = JSON.stringify(response.body);
  assert.equal(text.includes('secret'), false);
  assert.equal(text.includes('stack'), false);
});

test('scan rate limits return 429 before invoking the scan service', async (t) => {
  const scanLimiter = createScanLimiter({ requestLimit: 1, windowMs: 60_000, maxConcurrentScans: 2 });
  const { server, calls } = await startApi(t, { scanLimiter });
  const body = jsonBody({ target: 'https://example.test', authorized: true });

  const first = await request(server, {
    method: 'POST',
    path: '/api/scans',
    body,
    headers: { 'x-forwarded-for': '198.51.100.10' },
  });
  const rejected = await request(server, {
    method: 'POST',
    path: '/api/scans',
    body,
    headers: { 'x-forwarded-for': '203.0.113.20' },
  });

  assert.equal(first.statusCode, 201);
  assert.equal(rejected.statusCode, 429);
  assert.equal(rejected.body.error.code, 'SCAN_RATE_LIMITED');
  assert.match(rejected.headers['retry-after'], /^\d+$/);
  assert.ok(Number(rejected.headers['retry-after']) >= 1);
  assert.ok(Number(rejected.headers['retry-after']) <= 60);
  assert.equal(calls.runScan.length, 1, 'a rate-limited request must not reach scan record creation');
});

test('concurrency limits reject excess scans without creating records', async (t) => {
  let resolveFirstScan;
  let markFirstStarted;
  const firstStarted = new Promise((resolve) => { markFirstStarted = resolve; });
  const firstScan = new Promise((resolve) => { resolveFirstScan = resolve; });
  const scanLimiter = createScanLimiter({ requestLimit: 10, windowMs: 60_000, maxConcurrentScans: 1 });
  const { server, calls } = await startApi(t, {
    scanLimiter,
    runScan: async () => {
      markFirstStarted();
      return firstScan;
    },
  });
  const body = jsonBody({ target: 'https://example.test', authorized: true });
  const firstRequest = request(server, { method: 'POST', path: '/api/scans', body });
  await firstStarted;

  const rejected = await request(server, { method: 'POST', path: '/api/scans', body });
  assert.equal(rejected.statusCode, 429);
  assert.equal(rejected.body.error.code, 'SCAN_CAPACITY_REACHED');
  assert.equal(calls.runScan.length, 1);

  resolveFirstScan(makeScan());
  assert.equal((await firstRequest).statusCode, 201);
});

test('concurrency slots are released when scan execution fails', async (t) => {
  let scanAttempt = 0;
  const scanLimiter = createScanLimiter({ requestLimit: 10, windowMs: 60_000, maxConcurrentScans: 1 });
  const { server } = await startApi(t, {
    scanLimiter,
    runScan: async () => {
      scanAttempt += 1;
      if (scanAttempt === 1) {
        throw new ScanServiceError('SCAN_FAILED', 'private failure', {
          scanId: 45,
          cause: new ScannerError('NETWORK_ERROR', 'private network failure'),
        });
      }
      return makeScan();
    },
  });
  const body = jsonBody({ target: 'https://example.test', authorized: true });

  const failed = await request(server, { method: 'POST', path: '/api/scans', body });
  const next = await request(server, { method: 'POST', path: '/api/scans', body });

  assert.equal(failed.statusCode, 502);
  assert.equal(next.statusCode, 201);
  assert.equal(scanAttempt, 2);
});

test('concurrency slots are released after success and after an upstream timeout', async (t) => {
  let scanAttempt = 0;
  const scanLimiter = createScanLimiter({ requestLimit: 10, windowMs: 60_000, maxConcurrentScans: 1 });
  const { server } = await startApi(t, {
    scanLimiter,
    runScan: async () => {
      scanAttempt += 1;
      if (scanAttempt === 2) {
        throw new ScanServiceError('SCAN_FAILED', 'private timeout detail', {
          scanId: 46,
          cause: new ScannerError('REQUEST_TIMEOUT', 'private timeout detail'),
        });
      }
      return makeScan();
    },
  });
  const body = jsonBody({ target: 'https://example.test', authorized: true });

  const successful = await request(server, { method: 'POST', path: '/api/scans', body });
  const timedOut = await request(server, { method: 'POST', path: '/api/scans', body });
  const successfulAfterTimeout = await request(server, { method: 'POST', path: '/api/scans', body });

  assert.equal(successful.statusCode, 201);
  assert.equal(timedOut.statusCode, 504);
  assert.equal(successfulAfterTimeout.statusCode, 201);
  assert.equal(scanAttempt, 3, 'a released concurrency slot must allow the next scan');
});

test('GET /api/scans returns history with default and boundary pagination', async (t) => {
  const { server, calls } = await startApi(t);
  const defaultResponse = await request(server, { path: '/api/scans' });
  assert.equal(defaultResponse.statusCode, 200);
  assert.deepEqual(defaultResponse.body.data.pagination, { limit: 20, offset: 0 });
  assert.deepEqual(calls.retrieveScans[0], { limit: 20, offset: 0 });

  const boundaryResponse = await request(server, { path: '/api/scans?limit=100&offset=1000000' });
  assert.equal(boundaryResponse.statusCode, 200);
  assert.deepEqual(boundaryResponse.body.data.pagination, { limit: 100, offset: 1_000_000 });
  assert.deepEqual(calls.retrieveScans[1], { limit: 100, offset: 1_000_000 });
  assert.equal(Object.hasOwn(defaultResponse.body.data.scans[0], 'headers'), false);
});

test('GET /api/scans rejects invalid, repeated, or excessive pagination parameters', async (t) => {
  const { server, calls } = await startApi(t);
  const invalidPaths = [
    '/api/scans?limit=0',
    '/api/scans?limit=101',
    '/api/scans?offset=-1',
    '/api/scans?offset=1000001',
    '/api/scans?limit=1.5',
    '/api/scans?limit=1&limit=2',
    '/api/scans?offset=1&offset=2',
  ];

  for (const path of invalidPaths) {
    const response = await request(server, { path });
    assert.equal(response.statusCode, 400, path);
    assert.equal(response.body.error.code, 'INVALID_PAGINATION');
  }
  assert.equal(calls.retrieveScans.length, 0);
});

test('GET /api/scans/:scanId returns a scan and persisted findings', async (t) => {
  const { server, calls } = await startApi(t);
  const response = await request(server, { path: '/api/scans/7' });

  assert.equal(response.statusCode, 200);
  assert.equal(response.body.success, true);
  assert.equal(response.body.data.scan.id, 7);
  assert.equal(response.body.data.scan.findings[0].scan_id, 7);
  assert.deepEqual(calls.getScanResults, [7]);
});

test('GET /api/scans/:scanId/findings returns findings or 404 for a missing scan', async (t) => {
  const { server, calls } = await startApi(t);
  const existing = await request(server, { path: '/api/scans/7/findings' });
  assert.equal(existing.statusCode, 200);
  assert.equal(existing.body.data.scan_id, 7);
  assert.equal(existing.body.data.findings.length, 1);

  const missing = await request(server, { path: '/api/scans/99/findings' });
  assert.equal(missing.statusCode, 404);
  assert.equal(missing.body.error.code, 'SCAN_NOT_FOUND');
  assert.deepEqual(calls.getScanResults, [7, 99]);
});

test('scan retrieval returns 404 for missing scans and 400 for invalid IDs', async (t) => {
  const { server } = await startApi(t);
  const missing = await request(server, { path: '/api/scans/99' });
  assert.equal(missing.statusCode, 404);

  for (const id of ['0', '-1', '1.2', 'abc', '9007199254740992']) {
    const response = await request(server, { path: `/api/scans/${id}` });
    assert.equal(response.statusCode, 400, id);
    assert.equal(response.body.error.code, 'INVALID_SCAN_ID');
  }
});

test('malformed and oversized JSON receive safe 400 and 413 responses', async (t) => {
  const { server, calls } = await startApi(t);
  const malformed = await request(server, { method: 'POST', path: '/api/scans', body: '{broken json' });
  assert.equal(malformed.statusCode, 400);
  assert.equal(malformed.body.error.code, 'MALFORMED_JSON');

  const tooLargeBody = jsonBody({ target: `https://example.test/${'a'.repeat(20_000)}`, authorized: true });
  const oversized = await request(server, { method: 'POST', path: '/api/scans', body: tooLargeBody });
  assert.equal(oversized.statusCode, 413);
  assert.equal(oversized.body.error.code, 'PAYLOAD_TOO_LARGE');
  assert.equal(calls.runScan.length, 0);
});

test('upstream timeouts map to 504 and unexpected errors remain safe 500 responses', async (t) => {
  const timeoutApi = await startApi(t, {
    runScan: async () => {
      throw new ScanServiceError('SCAN_FAILED', 'private message', {
        scanId: 44,
        cause: new ScannerError('REQUEST_TIMEOUT', 'private timeout detail'),
      });
    },
  });
  const timeout = await request(timeoutApi.server, {
    method: 'POST', path: '/api/scans',
    body: jsonBody({ target: 'https://example.test', authorized: true }),
  });
  assert.equal(timeout.statusCode, 504);
  assert.equal(timeout.body.error.code, 'UPSTREAM_TIMEOUT');

  const internalApi = await startApi(t, {
    retrieveScans: () => { throw new Error('SQL error at /secret/internal/path'); },
  });
  const internal = await request(internalApi.server, { path: '/api/scans' });
  assert.equal(internal.statusCode, 500);
  assert.equal(internal.body.error.code, 'INTERNAL_ERROR');
  assert.equal(JSON.stringify(internal.body).includes('/secret'), false);
  assert.equal(JSON.stringify(internal.body).includes('SQL error'), false);
});

test('unmatched routes preserve the existing JSON 404 response', async (t) => {
  const { server } = await startApi(t);
  const response = await request(server, { path: '/api/unknown' });

  assert.equal(response.statusCode, 404);
  assert.deepEqual(response.body, {
    error: 'Not Found',
    message: 'The requested route was not found.',
  });
});
