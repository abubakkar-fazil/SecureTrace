const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const { createDatabase, openConnection } = require('../src/db/database');
const { createRepositories } = require('../src/db/repositories');
const schemaPath = path.join(__dirname, '..', 'src', 'db', 'schema.sql');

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

test('fresh database initialization applies all migrations and enables foreign keys', (t) => {
  const { db } = createTemporaryDatabase(t);

  assert.equal(db.pragma('foreign_keys', { simple: true }), 1);
  assert.equal(db.pragma('user_version', { simple: true }), 2);
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = ? ORDER BY name")
    .all('table')
    .map((row) => row.name);
  assert.deepEqual(tables, ['findings', 'remediation_notes', 'scans', 'sessions', 'sqlite_sequence', 'users']);
  assert.equal(db.pragma('foreign_keys', { simple: true }), 1);
});

test('versioned migration upgrades a pre-authentication database without replacing or reassigning records', (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrace-legacy-'));
  const databasePath = path.join(directory, 'legacy.db');
  let db = openConnection(databasePath);
  db.exec(fs.readFileSync(schemaPath, 'utf8'));
  const scanId = db.prepare('INSERT INTO scans (target, scan_type) VALUES (?, ?)')
    .run('https://legacy.example.test', 'website').lastInsertRowid;
  const findingId = db.prepare(`
    INSERT INTO findings (scan_id, rule_id, title, description, severity, evidence, recommendation, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(scanId, 'LEGACY-001', 'Existing finding', 'Existing description.', 'high', 'Existing evidence.', 'Existing recommendation.', 'fixed')
    .lastInsertRowid;
  const noteId = db.prepare(`
    INSERT INTO remediation_notes (finding_id, note, previous_status, new_status)
    VALUES (?, ?, ?, ?)
  `).run(findingId, 'Legacy remediation note.', 'open', 'fixed').lastInsertRowid;
  const originalScan = db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId);
  const originalFinding = db.prepare('SELECT * FROM findings WHERE id = ?').get(findingId);
  const originalNote = db.prepare('SELECT * FROM remediation_notes WHERE id = ?').get(noteId);
  const originalInode = fs.statSync(databasePath).ino;
  assert.equal(db.pragma('user_version', { simple: true }), 0);
  db.close();

  t.after(() => {
    if (db.open) db.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });

  db = createDatabase(databasePath);
  const migratedRepositories = createRepositories(db);

  assert.equal(db.pragma('user_version', { simple: true }), 2);
  assert.equal(fs.statSync(databasePath).ino, originalInode, 'migration updates the existing database file in place');
  assert.deepEqual(migratedRepositories.retrieveScanById(scanId), { ...originalScan, user_id: null });
  assert.deepEqual(db.prepare('SELECT * FROM findings WHERE id = ?').get(findingId), originalFinding);
  assert.deepEqual(db.prepare('SELECT * FROM remediation_notes WHERE id = ?').get(noteId), originalNote);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM scans').get().count, 1);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM findings').get().count, 1);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM remediation_notes').get().count, 1);
});

test('failed version 2 migration rolls back its partial DDL and leaves version 1 intact', (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrace-migration-rollback-'));
  const databasePath = path.join(directory, 'version-one.db');
  const db = openConnection(databasePath);
  db.exec(fs.readFileSync(schemaPath, 'utf8'));
  db.exec('CREATE TABLE sessions (existing_marker INTEGER)');
  db.pragma('user_version = 1');
  db.close();

  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));

  assert.throws(() => createDatabase(databasePath), /already exists/);
  const unchanged = openConnection(databasePath);
  t.after(() => { if (unchanged.open) unchanged.close(); });
  assert.equal(unchanged.pragma('user_version', { simple: true }), 1);
  assert.equal(
    unchanged.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type = ? AND name = ?")
      .get('table', 'users').count,
    0,
    'users table creation is rolled back when a later statement fails',
  );
  assert.equal(unchanged.prepare('SELECT COUNT(*) AS count FROM scans').get().count, 0);
});

test('database refuses schema versions newer than this application supports', (t) => {
  const { db, databasePath } = createTemporaryDatabase(t);
  db.pragma('user_version = 99');
  db.close();

  assert.throws(() => createDatabase(databasePath), /newer than supported version/);
  const reopened = openConnection(databasePath);
  t.after(() => { if (reopened.open) reopened.close(); });
  assert.equal(reopened.pragma('user_version', { simple: true }), 99);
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

test('user repository stores normalized unique emails and timestamped password hashes', (t) => {
  const { db, repositories } = createTemporaryDatabase(t);

  const user = repositories.createUser({
    email: '  Secure.User@Example.Test  ',
    passwordHash: '$argon2id$v=19$m=65536,t=3,p=4$test-hash',
  });

  assert.equal(user.email, 'secure.user@example.test');
  assert.equal(user.password_hash, '$argon2id$v=19$m=65536,t=3,p=4$test-hash');
  assert.match(user.created_at, /^\d{4}-\d{2}-\d{2}T.*Z$/);
  assert.match(user.updated_at, /^\d{4}-\d{2}-\d{2}T.*Z$/);
  assert.equal(repositories.retrieveUserByEmail('SECURE.USER@example.test').id, user.id);
  assert.equal(repositories.retrieveUserById(user.id).id, user.id);
  assert.throws(() => repositories.createUser({
    email: 'SECURE.USER@EXAMPLE.TEST',
    passwordHash: '$argon2id$another-hash',
  }), /UNIQUE constraint failed/);
  assert.throws(() => repositories.createUser({ email: 'no-hash@example.test' }), /password hash is required/);
  assert.deepEqual(
    db.prepare('PRAGMA table_info(users)').all().map((column) => column.name),
    ['id', 'email', 'password_hash', 'created_at', 'updated_at'],
  );
});

test('scan ownership foreign key accepts valid users, rejects missing users, and clears ownership on user deletion', (t) => {
  const { db, repositories } = createTemporaryDatabase(t);
  const user = repositories.createUser({ email: 'owner@example.test', passwordHash: '$argon2id$hash' });
  const scan = addScan(repositories);

  db.prepare('UPDATE scans SET user_id = ? WHERE id = ?').run(user.id, scan.id);
  assert.equal(repositories.retrieveScanById(scan.id).user_id, user.id);
  assert.throws(() => db.prepare('UPDATE scans SET user_id = ? WHERE id = ?').run(99999, scan.id), /FOREIGN KEY constraint failed/);

  db.prepare('DELETE FROM users WHERE id = ?').run(user.id);
  assert.equal(repositories.retrieveScanById(scan.id).user_id, null);
  assert.equal(repositories.retrieveScanById(scan.id).target, scan.target);
});

test('session repository stores safe serialized data and rejects nested password fields', (t) => {
  const { db, repositories } = createTemporaryDatabase(t);
  const session = repositories.storeSession({
    sessionId: 'session-test-1',
    sessionData: { userId: 7, csrfToken: 'test-token', flags: { remember: false } },
    expiresAt: '2030-01-02T03:04:05.000Z',
  });

  assert.equal(session.session_id, 'session-test-1');
  assert.equal(session.session_data, '{"userId":7,"csrfToken":"test-token","flags":{"remember":false}}');
  assert.equal(session.expires_at, '2030-01-02T03:04:05.000Z');
  assert.equal(repositories.retrieveSessionById(session.session_id).session_data, session.session_data);
  assert.throws(() => repositories.storeSession({
    sessionId: 'unsafe-session',
    sessionData: { auth: { password_hash: '$argon2id$secret' } },
    expiresAt: '2030-01-02T03:04:05.000Z',
  }), /cannot contain passwords or password hashes/);

  assert.throws(() => db.prepare(`
    INSERT INTO sessions (session_id, session_data, expires_at)
    VALUES (?, ?, ?)
  `).run('unsafe-sql-session', '{"nested":{"password":"plaintext"}}', '2030-01-02T03:04:05.000Z'), /cannot contain password fields/);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM sessions').get().count, 1);
});

test('expired sessions can be identified and removed without deleting active sessions', (t) => {
  const { db, repositories } = createTemporaryDatabase(t);
  const expired = repositories.storeSession({
    sessionId: 'expired-session',
    sessionData: { userId: 4 },
    expiresAt: '2024-01-01T00:00:00.000Z',
  });
  const active = repositories.storeSession({
    sessionId: 'active-session',
    sessionData: { userId: 5 },
    expiresAt: '2027-01-01T00:00:00.000Z',
  });

  assert.equal(db.prepare('SELECT expires_at <= ? AS expired FROM sessions WHERE session_id = ?')
    .get('2025-01-01T00:00:00.000Z', expired.session_id).expired, 1);
  assert.equal(repositories.deleteExpiredSessions('2025-01-01T00:00:00.000Z'), 1);
  assert.equal(repositories.retrieveSessionById(expired.session_id), undefined);
  assert.equal(repositories.retrieveSessionById(active.session_id).session_id, active.session_id);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM sessions').get().count, 1);
});

test('reopening an already migrated database does not repeat migrations or lose records', (t) => {
  const { db, databasePath } = createTemporaryDatabase(t);
  const scan = addScan(createRepositories(db));
  db.close();

  const reopened = createDatabase(databasePath);
  t.after(() => { if (reopened.open) reopened.close(); });
  const repositories = createRepositories(reopened);

  assert.equal(reopened.pragma('user_version', { simple: true }), 2);
  assert.equal(repositories.retrieveScanById(scan.id).user_id, null);
  assert.equal(reopened.prepare('SELECT COUNT(*) AS count FROM users').get().count, 0);
  assert.equal(reopened.prepare('SELECT COUNT(*) AS count FROM sessions').get().count, 0);
});
