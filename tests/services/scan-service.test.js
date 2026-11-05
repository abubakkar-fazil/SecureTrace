const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const { createDatabase } = require('../../src/db/database');
const { createRepositories } = require('../../src/db/repositories');
const { createScanService } = require('../../src/services/scan-service');

const originalTarget = 'https://user:secret@example.test/path/to/page?token=private#section';

function createTemporaryService(t, scanner) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrace-service-test-'));
  const databasePath = path.join(directory, 'service.db');
  const db = createDatabase(databasePath);
  const repositories = createRepositories(db);

  t.after(() => {
    if (db.open) db.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });

  return {
    db,
    databasePath,
    directory,
    repositories,
    service: createScanService({ repositories, scanner }),
  };
}

function makeFinding(ruleId, overrides = {}) {
  return {
    rule_id: ruleId,
    title: `Finding ${ruleId}`,
    description: 'A passive security configuration finding.',
    severity: 'medium',
    evidence: 'A security response header is absent.',
    recommendation: 'Configure the recommended response header.',
    status: 'open',
    ...overrides,
  };
}

test('successfully runs, persists and retrieves a scan with multiple findings', async (t) => {
  let receivedTarget;
  let receivedAuthorization;
  const scanner = async (target, options) => {
    receivedTarget = target;
    receivedAuthorization = options.authorized;
    return { findings: [makeFinding('WEB-CSP'), makeFinding('WEB-HSTS', { severity: 'low' })] };
  };
  const { repositories, service } = createTemporaryService(t, scanner);

  const result = await service.runScan({ target: originalTarget, authorized: true });

  assert.equal(receivedTarget, originalTarget);
  assert.equal(receivedAuthorization, true);
  assert.equal(result.status, 'completed');
  assert.equal(result.scan_type, 'website');
  assert.match(result.completed_at, /^\d{4}-\d{2}-\d{2}T.*Z$/);
  assert.equal(result.target, 'https://example.test');
  assert.equal(result.findings.length, 2);
  assert.ok(result.findings.every((finding) => finding.scan_id === result.id));
  assert.equal(repositories.retrieveScanById(result.id).status, 'completed');
  assert.equal(result.target.includes('secret'), false);
  assert.equal(result.target.includes('/path'), false);
  assert.equal(result.target.includes('token'), false);
});

test('successfully completes a scan with zero findings', async (t) => {
  const { service } = createTemporaryService(t, async () => ({ findings: [] }));

  const result = await service.runScan({ target: 'https://example.test', authorized: true });

  assert.equal(result.status, 'completed');
  assert.deepEqual(result.findings, []);
  assert.ok(result.completed_at);
});

test('transitions the scan to running before invoking the scanner', async (t) => {
  let observedStatus;
  let repositories;
  const scanner = async () => {
    const scan = repositories.retrieveScans()[0];
    observedStatus = scan.status;
    return { findings: [] };
  };
  const setup = createTemporaryService(t, scanner);
  repositories = setup.repositories;

  const result = await setup.service.runScan({ target: 'https://example.test', authorized: true });

  assert.equal(observedStatus, 'running');
  assert.equal(result.status, 'completed');
});

test('marks a scanner failure as failed and reports its scan ID', async (t) => {
  const { service, repositories } = createTemporaryService(t, async () => {
    throw new Error('sensitive internal scanner detail');
  });

  await assert.rejects(service.runScan({ target: 'https://example.test', authorized: true }), (error) => {
    assert.equal(error.code, 'SCAN_FAILED');
    assert.match(error.message, /marked failed/);
    assert.equal(error.message.includes('sensitive internal scanner detail'), false);
    const savedScan = repositories.retrieveScanById(error.scanId);
    assert.equal(savedScan.status, 'failed');
    assert.match(savedScan.completed_at, /^\d{4}-\d{2}-\d{2}T.*Z$/);
    return true;
  });
});

test('rolls back all findings on insertion failure and records a failed scan', async (t) => {
  const { db, repositories, service } = createTemporaryService(t, async () => ({
    findings: [makeFinding('GOOD-001'), makeFinding('FAIL-INSERT')],
  }));
  db.exec(`
    CREATE TRIGGER reject_test_finding
    BEFORE INSERT ON findings
    WHEN NEW.rule_id = 'FAIL-INSERT'
    BEGIN
      SELECT RAISE(ABORT, 'simulated finding insertion failure');
    END;
  `);

  await assert.rejects(service.runScan({ target: 'https://example.test', authorized: true }), (error) => {
    assert.equal(error.code, 'FINDINGS_PERSISTENCE_FAILED');
    const savedScan = repositories.retrieveScanById(error.scanId);
    assert.equal(savedScan.status, 'failed');
    assert.equal(repositories.retrieveFindingsForScan(error.scanId).length, 0);
    return true;
  });
});

test('reports both finding persistence and failed-status update failures', async (t) => {
  const { db, repositories, service } = createTemporaryService(t, async () => ({
    findings: [makeFinding('FAIL-INSERT')],
  }));
  db.exec(`
    CREATE TRIGGER reject_test_finding
    BEFORE INSERT ON findings
    WHEN NEW.rule_id = 'FAIL-INSERT'
    BEGIN
      SELECT RAISE(ABORT, 'simulated insertion failure');
    END;
    CREATE TRIGGER reject_failed_status
    BEFORE UPDATE OF status ON scans
    WHEN NEW.status = 'failed'
    BEGIN
      SELECT RAISE(ABORT, 'simulated status update failure');
    END;
  `);

  await assert.rejects(service.runScan({ target: 'https://example.test', authorized: true }), (error) => {
    assert.equal(error.code, 'FINDINGS_PERSISTENCE_FAILED_AND_STATUS_UPDATE_FAILED');
    assert.match(error.message, /findings could not be saved/);
    assert.match(error.message, /failure status also could not be saved/);
    assert.equal(repositories.retrieveScanById(error.scanId).status, 'running');
    assert.equal(repositories.retrieveFindingsForScan(error.scanId).length, 0);
    return true;
  });
});

test('rejects malformed or unsupported targets before creating a database record', async (t) => {
  const { service, repositories } = createTemporaryService(t, async () => ({ findings: [] }));

  await assert.rejects(service.runScan({ target: 'not a URL', authorized: true }), { code: 'INVALID_TARGET' });
  await assert.rejects(service.runScan({ target: 'file:///etc/passwd', authorized: true }), { code: 'INVALID_TARGET' });
  assert.deepEqual(repositories.retrieveScans(), []);
});

test('persists scan status and findings after reopening the temporary database', async (t) => {
  const setup = createTemporaryService(t, async () => ({ findings: [makeFinding('WEB-CSP')] }));
  const result = await setup.service.runScan({ target: 'https://example.test', authorized: true });
  setup.db.close();

  const reopenedDb = createDatabase(setup.databasePath);
  t.after(() => {
    if (reopenedDb.open) reopenedDb.close();
  });
  const reopenedRepositories = createRepositories(reopenedDb);
  const reopenedService = createScanService({ repositories: reopenedRepositories, scanner: async () => ({ findings: [] }) });
  const persisted = reopenedService.getScanResults(result.id);

  assert.equal(persisted.status, 'completed');
  assert.equal(persisted.findings.length, 1);
  assert.equal(persisted.findings[0].scan_id, result.id);
});

test('retrieves null for a scan ID that does not exist', (t) => {
  const { service } = createTemporaryService(t, async () => ({ findings: [] }));
  assert.equal(service.getScanResults(99999), null);
});
