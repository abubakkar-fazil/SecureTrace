const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const { createDatabase, openConnection } = require('../src/db/database');
const { createRepositories } = require('../src/db/repositories');

function createTemporaryDatabase(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrace-test-'));
  const databasePath = path.join(directory, 'test.db');
  const db = createDatabase(databasePath);

  t.after(() => {
    if (db.open) {
      db.close();
    }

    // Removing the directory also cleans up SQLite journal, WAL, and SHM files.
    fs.rmSync(directory, { recursive: true, force: true });
  });

  return { db, databasePath, directory, repositories: createRepositories(db) };
}

function addScan(repositories) {
  return repositories.createScan({
    target: 'https://example.test',
    scanType: 'website',
  });
}

function addFinding(repositories, scanId, options = {}) {
  return repositories.createFinding({
    scanId,
    ruleId: 'SEC-001',
    title: 'Missing security header',
    description: 'A security response header is missing.',
    severity: options.severity || 'medium',
    evidence: 'Response did not include the expected header.',
    recommendation: 'Configure the response header.',
    status: options.status || 'open',
  });
}

test('database initialization creates all expected tables and enables foreign keys', (t) => {
  const { db } = createTemporaryDatabase(t);

  assert.equal(db.pragma('foreign_keys', { simple: true }), 1);
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = ? ORDER BY name")
    .all('table')
    .map((row) => row.name);
  assert.deepEqual(tables, ['findings', 'remediation_notes', 'scans', 'sqlite_sequence']);
});

test('database initialization and reopening enforce owner-only POSIX permissions', { skip: process.platform === 'win32' }, (t) => {
  const { db, databasePath, directory } = createTemporaryDatabase(t);

  assert.equal(fs.statSync(directory).mode & 0o777, 0o700);
  assert.equal(fs.statSync(databasePath).mode & 0o777, 0o600);

  db.close();
  fs.chmodSync(directory, 0o755);
  fs.chmodSync(databasePath, 0o644);
  assert.throws(() => createDatabase(databasePath), /owner-only permissions/);

  fs.chmodSync(directory, 0o700);
  const reopenedDatabase = createDatabase(databasePath);
  t.after(() => {
    if (reopenedDatabase.open) reopenedDatabase.close();
  });

  assert.equal(fs.statSync(directory).mode & 0o777, 0o700);
  assert.equal(fs.statSync(databasePath).mode & 0o777, 0o600);
});

test('scans can be created, retrieved, and listed', (t) => {
  const { repositories } = createTemporaryDatabase(t);

  const created = addScan(repositories);

  assert.equal(repositories.retrieveScanById(created.id).target, 'https://example.test');
  assert.deepEqual(repositories.retrieveScans().map((scan) => scan.id), [created.id]);
  assert.match(created.created_at, /^\d{4}-\d{2}-\d{2}T.*Z$/);
});

test('findings can be created and retrieved for a scan', (t) => {
  const { repositories } = createTemporaryDatabase(t);
  const scan = addScan(repositories);

  const created = addFinding(repositories, scan.id);
  const findings = repositories.retrieveFindingsForScan(scan.id);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, created.id);
  assert.equal(findings[0].severity, 'medium');
});

test('remediation notes record a status change and update the finding atomically', (t) => {
  const { repositories } = createTemporaryDatabase(t);
  const scan = addScan(repositories);
  const finding = addFinding(repositories, scan.id);

  const note = repositories.addRemediationNote({
    findingId: finding.id,
    note: 'The header is now configured.',
    newStatus: 'fixed',
  });

  assert.equal(note.previous_status, 'open');
  assert.equal(note.new_status, 'fixed');
  assert.equal(note.finding_id, finding.id);
  assert.equal(repositories.retrieveFindingsForScan(scan.id)[0].status, 'fixed');
});

test('foreign-key enforcement rejects findings for a missing scan on every connection', (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrace-test-'));
  const databasePath = path.join(directory, 'test.db');
  const db = createDatabase(databasePath);
  const secondConnection = openConnection(databasePath);
  t.after(() => {
    if (secondConnection.open) {
      secondConnection.close();
    }
    if (db.open) {
      db.close();
    }
    fs.rmSync(directory, { recursive: true, force: true });
  });

  assert.equal(secondConnection.pragma('foreign_keys', { simple: true }), 1);
  const repositories = createRepositories(secondConnection);

  assert.throws(() => addFinding(repositories, 9999), /FOREIGN KEY constraint failed/);
  assert.equal(db.pragma('foreign_keys', { simple: true }), 1);
});

test('invalid severity and status values are rejected by database constraints', (t) => {
  const { db, repositories } = createTemporaryDatabase(t);
  const scan = addScan(repositories);

  assert.throws(() => addFinding(repositories, scan.id, { severity: 'urgent' }), /CHECK constraint failed/);
  assert.throws(() => addFinding(repositories, scan.id, { status: 'ignored' }), /CHECK constraint failed/);
  assert.throws(() => repositories.createScan({
    target: 'https://example.test',
    scanType: 'website',
    status: 'queued',
  }), /CHECK constraint failed/);
  assert.throws(() => repositories.addRemediationNote({
    findingId: addFinding(repositories, scan.id).id,
    note: 'This status is invalid.',
    newStatus: 'ignored',
  }), /CHECK constraint failed/);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM remediation_notes').get().count, 0);
});

test('deleting a scan cascades to findings and remediation notes', (t) => {
  const { db, repositories } = createTemporaryDatabase(t);
  const scan = addScan(repositories);
  const finding = addFinding(repositories, scan.id);
  repositories.addRemediationNote({
    findingId: finding.id,
    note: 'Work started.',
    newStatus: 'in_progress',
  });

  db.prepare('DELETE FROM scans WHERE id = ?').run(scan.id);

  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM findings WHERE scan_id = ?').get(scan.id).count, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM remediation_notes WHERE finding_id = ?')
    .get(finding.id).count, 0);
});

test('database data persists after closing and reopening the file', (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrace-persist-'));
  const databasePath = path.join(directory, 'persist.db');
  let db = createDatabase(databasePath);
  const repositories = createRepositories(db);
  const scan = addScan(repositories);
  db.close();

  t.after(() => {
    if (db.open) {
      db.close();
    }
    fs.rmSync(directory, { recursive: true, force: true });
  });

  db = createDatabase(databasePath);
  assert.equal(createRepositories(db).retrieveScanById(scan.id).target, 'https://example.test');
});

test('remediation notes allow a null previous status', (t) => {
  const { db } = createTemporaryDatabase(t);
  const scanId = db.prepare("INSERT INTO scans (target, scan_type) VALUES (?, ?)")
    .run('https://example.test', 'website').lastInsertRowid;
  const findingId = db.prepare(`
    INSERT INTO findings (scan_id, rule_id, title, description, severity, evidence, recommendation)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(scanId, 'SEC-002', 'A title', 'A description', 'low', 'Evidence', 'Recommendation')
    .lastInsertRowid;

  const result = db.prepare(`
    INSERT INTO remediation_notes (finding_id, note, previous_status, new_status)
    VALUES (?, ?, ?, ?)
  `).run(findingId, 'Initial note.', null, 'open');

  assert.equal(db.prepare('SELECT previous_status FROM remediation_notes WHERE id = ?')
    .get(result.lastInsertRowid).previous_status, null);
});
