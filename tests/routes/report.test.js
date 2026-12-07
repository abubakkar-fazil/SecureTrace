const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const { createDatabase } = require('../../src/db/database');
const { createRepositories } = require('../../src/db/repositories');
const { createScanService } = require('../../src/services/scan-service');
const { buildReportData } = require('../../src/reports/pdf-report');
const exportedApp = require('../../src/server');

async function createFixture(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrace-report-'));
  const databasePath = path.join(directory, 'report-test.db');
  const db = createDatabase(databasePath);
  const repositories = createRepositories(db);
  let scannerCalls = 0;
  const scanService = createScanService({
    repositories,
    scanner: async () => {
      scannerCalls += 1;
      throw new Error('Report generation must never run the scanner.');
    },
  });
  const app = exportedApp.createApp({ scanService, repositories });
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    if (db.open) db.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  return { db, repositories, scanService, server, getScannerCalls: () => scannerCalls };
}

function request(server, path) {
  const address = server.address();
  return new Promise((resolve, reject) => {
    http.get({ hostname: '127.0.0.1', port: address.port, path }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks),
      }));
    }).on('error', reject);
  });
}

function createCompletedScan(repositories, findings = []) {
  const scan = repositories.createScan({
    target: 'https://audit.example.test',
    scanType: 'website',
    status: 'pending',
  });
  repositories.markScanRunning(scan.id);
  repositories.saveFindingsAndCompleteScan(scan.id, findings);
  return scan.id;
}

function finding(overrides = {}) {
  return {
    rule_id: 'WEB-CSP',
    title: 'Content policy missing',
    description: 'A persisted description with enough detail to be reported.',
    severity: 'critical',
    evidence: 'Content-Security-Policy was absent.',
    recommendation: 'Configure a suitable policy.',
    status: 'open',
    ...overrides,
  };
}

test('completed scan report uses persisted records, returns a PDF, and does not mutate data or scan again', async (t) => {
  const fixture = await createFixture(t);
  const scanId = createCompletedScan(fixture.repositories, [
    finding({ severity: 'critical' }),
    finding({ rule_id: 'WEB-HSTS', title: 'Transport policy missing', severity: 'high' }),
    finding({ rule_id: 'WEB-REF', title: 'Referrer policy missing', severity: 'medium' }),
    finding({ rule_id: 'WEB-XCTO', title: 'Content type option missing', severity: 'low' }),
    finding({ rule_id: 'WEB-COOKIES', title: 'Cookie attribute information', severity: 'info' }),
  ]);

  const persistedScanBefore = fixture.repositories.retrieveScanById(scanId);
  const persistedFindingsBefore = fixture.repositories.retrieveFindingsForScan(scanId);
  const reportData = buildReportData(fixture.scanService.getScanResults(scanId));
  assert.deepEqual(reportData.severityCounts, { critical: 1, high: 1, medium: 1, low: 1, info: 1 });
  assert.equal(reportData.findings[0].title, persistedFindingsBefore[0].title);
  assert.equal(reportData.findings[0].recommendation, persistedFindingsBefore[0].recommendation);

  const response = await request(fixture.server, `/api/scans/${scanId}/report.pdf`);
  assert.equal(response.statusCode, 200);
  assert.match(response.headers['content-type'], /application\/pdf/);
  assert.equal(response.headers['content-disposition'], `attachment; filename="securetrace-scan-${scanId}-report.pdf"`);
  assert.equal(response.body.subarray(0, 5).toString(), '%PDF-');
  assert.ok(response.body.length > 1000);
  assert.deepEqual(fixture.repositories.retrieveScanById(scanId), persistedScanBefore);
  assert.deepEqual(fixture.repositories.retrieveFindingsForScan(scanId), persistedFindingsBefore);
  assert.equal(fixture.repositories.retrieveScans({ limit: 100, offset: 0 }).length, 1);
  assert.equal(fixture.getScannerCalls(), 0);
});

test('completed scan with zero findings still produces a valid report and zero severity counts', async (t) => {
  const fixture = await createFixture(t);
  const scanId = createCompletedScan(fixture.repositories);
  const reportData = buildReportData(fixture.scanService.getScanResults(scanId));
  assert.equal(reportData.findings.length, 0);
  assert.deepEqual(reportData.severityCounts, { critical: 0, high: 0, medium: 0, low: 0, info: 0 });

  const response = await request(fixture.server, `/api/scans/${scanId}/report.pdf`);
  assert.equal(response.statusCode, 200);
  assert.equal(response.body.subarray(0, 5).toString(), '%PDF-');
});

test('long persisted finding fields flow onto additional PDF pages', async (t) => {
  const fixture = await createFixture(t);
  const scanId = createCompletedScan(fixture.repositories, [finding({
    description: 'Long description. '.repeat(650),
    evidence: 'Long evidence. '.repeat(500),
    recommendation: 'Long recommendation. '.repeat(500),
  })]);

  const response = await request(fixture.server, `/api/scans/${scanId}/report.pdf`);
  assert.equal(response.statusCode, 200);
  const pageCount = (response.body.toString('latin1').match(/\/Type\s*\/Page\b/g) || []).length;
  assert.ok(pageCount > 1, 'long finding content should continue onto later pages rather than being clipped');
});

test('report endpoint rejects invalid IDs, missing scans, and scans not completed', async (t) => {
  const fixture = await createFixture(t);
  const pending = fixture.repositories.createScan({
    target: 'https://pending.example.test',
    scanType: 'website',
    status: 'pending',
  });

  const invalid = await request(fixture.server, '/api/scans/nope/report.pdf');
  assert.equal(invalid.statusCode, 400);
  assert.match(invalid.headers['content-type'], /application\/json/);
  const missing = await request(fixture.server, '/api/scans/999/report.pdf');
  assert.equal(missing.statusCode, 404);
  const notCompleted = await request(fixture.server, `/api/scans/${pending.id}/report.pdf`);
  assert.equal(notCompleted.statusCode, 409);
  assert.equal(fixture.getScannerCalls(), 0);
  assert.equal(fixture.repositories.retrieveScanById(pending.id).status, 'pending');
});
