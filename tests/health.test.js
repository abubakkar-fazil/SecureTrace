const assert = require('node:assert/strict');
const test = require('node:test');
const http = require('node:http');

const app = require('../src/server');

function makeRequest(server, path) {
  const address = server.address();

  return new Promise((resolve, reject) => {
    const request = http.get(
      {
        hostname: '127.0.0.1',
        port: address.port,
        path,
      },
      (response) => {
        let body = '';

        response.setEncoding('utf8');
        response.on('data', (chunk) => {
          body += chunk;
        });
        response.on('end', () => {
          resolve({
            statusCode: response.statusCode,
            headers: response.headers,
            body: JSON.parse(body),
          });
        });
      },
    );

    request.on('error', reject);
  });
}

test('GET /api/health returns the SecureTrace health status', async (context) => {
  const server = app.listen(0, '127.0.0.1');
  context.after(() => new Promise((resolve) => server.close(resolve)));
  await new Promise((resolve) => server.once('listening', resolve));

  const response = await makeRequest(server, '/api/health');

  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.body, {
    status: 'healthy',
    application: 'SecureTrace',
  });
  assert.equal(response.headers['x-content-type-options'], 'nosniff');
});

test('unknown routes return a JSON 404 response', async (context) => {
  const server = app.listen(0, '127.0.0.1');
  context.after(() => new Promise((resolve) => server.close(resolve)));
  await new Promise((resolve) => server.once('listening', resolve));

  const response = await makeRequest(server, '/api/missing');

  assert.equal(response.statusCode, 404);
  assert.equal(response.headers['content-type'].includes('application/json'), true);
  assert.deepEqual(response.body, {
    error: 'Not Found',
    message: 'The requested route was not found.',
  });
});
