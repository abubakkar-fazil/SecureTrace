const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const test = require('node:test');
const { createHttpClient } = require('../../src/scanner/http-client');
const { createScanner } = require('../../src/scanner/scanner');

function createMockRequestModule({ statusCode = 200, headers = {}, chunks = [], delayMs = 0, error } = {}) {
  const state = { requests: [], options: null };

  state.module = {
    request(options, callback) {
      state.requests.push({ options });
      state.options = options;
      const request = new EventEmitter();
      request.destroy = (requestError) => {
        if (requestError) queueMicrotask(() => request.emit('error', requestError));
      };
      request.end = () => {
        setTimeout(() => {
          if (error) {
            request.emit('error', error);
            return;
          }
          const response = new EventEmitter();
          response.statusCode = statusCode;
          response.headers = headers;
          response.destroy = () => response.emit('aborted');
          callback(response);
          for (const chunk of chunks) response.emit('data', Buffer.from(chunk));
          response.emit('end');
        }, delayMs);
      };
      return request;
    },
  };

  return state;
}

function validatedTarget(protocol = 'https:') {
  return {
    protocol,
    hostname: 'example.test',
    port: protocol === 'https:' ? 443 : 80,
    requestPath: '/',
    selectedAddress: { address: '93.184.216.34', family: 4 },
  };
}

test('pins the request to the validated IP and preserves HTTPS hostname verification', async () => {
  const mock = createMockRequestModule();
  const client = createHttpClient({ httpsModule: mock.module });

  await client(validatedTarget());

  assert.equal(mock.requests.length, 1);
  assert.equal(mock.options.hostname, 'example.test');
  assert.equal(mock.options.servername, 'example.test');
  assert.equal(mock.options.rejectUnauthorized, true);
  const address = await new Promise((resolve, reject) => {
    mock.options.lookup('example.test', {}, (error, value) => error ? reject(error) : resolve(value));
  });
  assert.equal(address, '93.184.216.34');
});

test('rejects redirects without making a second request', async () => {
  const mock = createMockRequestModule({ statusCode: 302, headers: { location: 'https://other.test/' } });
  const client = createHttpClient({ httpsModule: mock.module });

  await assert.rejects(client(validatedTarget()), { code: 'REDIRECT_REJECTED' });
  assert.equal(mock.requests.length, 1);
});

test('aborts responses that exceed the configured size limit', async () => {
  const mock = createMockRequestModule({ chunks: ['123456', '789'] });
  const client = createHttpClient({ httpsModule: mock.module, maxResponseBytes: 8 });

  await assert.rejects(client(validatedTarget()), { code: 'RESPONSE_TOO_LARGE' });
  assert.equal(mock.requests.length, 1);
});

test('rejects a response whose declared content length exceeds the configured limit', async () => {
  const mock = createMockRequestModule({ headers: { 'content-length': '100' } });
  const client = createHttpClient({ httpsModule: mock.module, maxResponseBytes: 8 });

  await assert.rejects(client(validatedTarget()), { code: 'RESPONSE_TOO_LARGE' });
});

test('returns controlled timeout and network errors', async () => {
  const slowMock = createMockRequestModule({ delayMs: 30 });
  const timedClient = createHttpClient({ httpsModule: slowMock.module, timeoutMs: 5 });
  await assert.rejects(timedClient(validatedTarget()), { code: 'REQUEST_TIMEOUT' });

  const failedMock = createMockRequestModule({ error: new Error('socket failure') });
  const failedClient = createHttpClient({ httpsModule: failedMock.module });
  await assert.rejects(failedClient(validatedTarget()), { code: 'NETWORK_ERROR' });
});

test('overall scan deadline stops after DNS timeout and ignores a late DNS result', async () => {
  let finishValidation;
  let httpCalls = 0;
  const delayedValidation = new Promise((resolve) => { finishValidation = resolve; });
  const scanner = createScanner({
    scanDeadlineMs: 20,
    validator: () => delayedValidation,
    httpClient: async () => {
      httpCalls += 1;
      return { statusCode: 200, headers: {} };
    },
  });

  await assert.rejects(scanner('https://example.test', { authorized: true }), { code: 'REQUEST_TIMEOUT' });
  finishValidation(validatedTarget());
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(httpCalls, 0, 'late DNS validation must not start an HTTP request');
});

test('HTTP request timeout is capped by the remaining scan deadline', async () => {
  const mock = createMockRequestModule({ delayMs: 30 });
  const client = createHttpClient({ httpsModule: mock.module, timeoutMs: 100 });

  await assert.rejects(client(validatedTarget(), { timeoutMs: 5 }), { code: 'REQUEST_TIMEOUT' });
  assert.equal(mock.requests.length, 1);
});

test('orchestrates one validated request and returns structured findings without raw headers', async () => {
  let validationCalls = 0;
  let httpCalls = 0;
  const scanner = createScanner({
    validator: async (_target, options) => {
      validationCalls += 1;
      assert.equal(options.authorized, true);
      return { ...validatedTarget(), url: new URL('https://example.test/private?token=secret') };
    },
    httpClient: async () => {
      httpCalls += 1;
      return { statusCode: 200, headers: { 'set-cookie': ['sid=private-value'] } };
    },
    analyzer: async () => [{
      rule_id: 'WEB-CSP', title: 'Missing CSP', description: 'Missing.',
      severity: 'medium', evidence: 'CSP absent.', recommendation: 'Add CSP.', status: 'open',
    }],
  });

  const result = await scanner('https://example.test/private?token=secret', { authorized: true });

  assert.equal(validationCalls, 1);
  assert.equal(httpCalls, 1);
  assert.equal(result.target, 'https://example.test');
  assert.equal(result.summary.finding_count, 1);
  assert.equal(JSON.stringify(result).includes('private-value'), false);
  assert.equal(JSON.stringify(result).includes('token=secret'), false);
});
