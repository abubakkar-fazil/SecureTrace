function normalizeEmail(email) {
  if (typeof email !== 'string' || email.trim().length === 0) {
    throw new TypeError('Email must be a non-empty string.');
  }
  return email.trim().toLowerCase();
}

function normalizeUtcTimestamp(value, fieldName) {
  if (!(value instanceof Date) && typeof value !== 'string') {
    throw new TypeError(`${fieldName} must be a valid date.`);
  }
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new TypeError(`${fieldName} must be a valid date.`);
  }
  return date.toISOString();
}

function serializeSafeSessionData(sessionData) {
  if (!sessionData || typeof sessionData !== 'object' || Array.isArray(sessionData)) {
    throw new TypeError('Session data must be a JSON object.');
  }

  let serialized;
  try {
    serialized = JSON.stringify(sessionData);
  } catch (error) {
    throw new TypeError('Session data must be JSON serializable.');
  }

  const serializedData = JSON.parse(serialized);

  function containsPasswordField(value) {
    if (!value || typeof value !== 'object') return false;

    return Object.entries(value).some(([key, child]) => {
      const normalizedKey = key.toLowerCase().replace(/[^a-z]/g, '');
      const isPasswordField = normalizedKey.includes('password')
        || normalizedKey === 'passwd'
        || normalizedKey === 'passhash';
      return isPasswordField || containsPasswordField(child);
    });
  }

  if (containsPasswordField(serializedData)) {
    throw new TypeError('Session data cannot contain passwords or password hashes.');
  }

  return serialized;
}

function createRepositories(db) {
  const insertUser = db.prepare(`
    INSERT INTO users (email, password_hash)
    VALUES (@email, @passwordHash)
  `);
  const getUserById = db.prepare('SELECT * FROM users WHERE id = ?');
  const getUserByEmail = db.prepare('SELECT * FROM users WHERE email = ?');
  const insertSession = db.prepare(`
    INSERT INTO sessions (session_id, session_data, expires_at)
    VALUES (@sessionId, @sessionData, @expiresAt)
  `);
  const getSessionById = db.prepare('SELECT * FROM sessions WHERE session_id = ?');
  const deleteExpiredSessionRows = db.prepare('DELETE FROM sessions WHERE expires_at <= @now');
  const insertScan = db.prepare(`
    INSERT INTO scans (target, scan_type, status)
    VALUES (@target, @scanType, @status)
  `);
  const getScan = db.prepare('SELECT * FROM scans WHERE id = ?');
  const listScans = db.prepare(`
    SELECT * FROM scans
    ORDER BY created_at DESC, id DESC
    LIMIT @limit OFFSET @offset
  `);
  const insertFinding = db.prepare(`
    INSERT INTO findings (
      scan_id, rule_id, title, description, severity, evidence, recommendation, status
    ) VALUES (
      @scanId, @ruleId, @title, @description, @severity, @evidence, @recommendation, @status
    )
  `);
  const getFindingsForScan = db.prepare(`
    SELECT * FROM findings WHERE scan_id = ? ORDER BY created_at DESC, id DESC
  `);
  const getFinding = db.prepare('SELECT * FROM findings WHERE id = ?');
  const markScanRunningStatement = db.prepare(`
    UPDATE scans
    SET status = 'running'
    WHERE id = @scanId AND status = 'pending'
  `);
  const markScanFailedStatement = db.prepare(`
    UPDATE scans
    SET status = 'failed', completed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
    WHERE id = @scanId AND status IN ('pending', 'running')
  `);
  const markScanCompletedStatement = db.prepare(`
    UPDATE scans
    SET status = 'completed', completed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
    WHERE id = @scanId AND status = 'running'
  `);
  const updateFindingStatus = db.prepare(`
    UPDATE findings
    SET status = @status, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
    WHERE id = @findingId
  `);
  const insertRemediationNote = db.prepare(`
    INSERT INTO remediation_notes (finding_id, note, previous_status, new_status)
    VALUES (@findingId, @note, @previousStatus, @newStatus)
  `);

  const addRemediationNoteTransaction = db.transaction((noteData) => {
    const finding = getFinding.get(noteData.findingId);
    if (!finding) {
      throw new Error(`Finding ${noteData.findingId} does not exist.`);
    }

    const previousStatus = noteData.previousStatus === undefined
      ? finding.status
      : noteData.previousStatus;

    updateFindingStatus.run({
      findingId: noteData.findingId,
      status: noteData.newStatus,
    });

    const result = insertRemediationNote.run({
      findingId: noteData.findingId,
      note: noteData.note,
      previousStatus,
      newStatus: noteData.newStatus,
    });

    return db.prepare('SELECT * FROM remediation_notes WHERE id = ?').get(result.lastInsertRowid);
  });

  const saveFindingsAndCompleteScanTransaction = db.transaction((scanId, findings) => {
    const scan = getScan.get(scanId);
    if (!scan) {
      throw new Error(`Scan ${scanId} does not exist.`);
    }
    if (scan.status !== 'running') {
      throw new Error(`Scan ${scanId} must be running before it can be completed.`);
    }

    for (const finding of findings) {
      insertFinding.run({
        scanId,
        ruleId: finding.rule_id,
        title: finding.title,
        description: finding.description,
        severity: finding.severity,
        evidence: finding.evidence,
        recommendation: finding.recommendation,
        status: finding.status,
      });
    }

    const updateResult = markScanCompletedStatement.run({ scanId });
    if (updateResult.changes !== 1) {
      throw new Error(`Scan ${scanId} could not transition to completed.`);
    }
  });

  function createScan({ target, scanType, status = 'pending' }) {
    const result = insertScan.run({ target, scanType, status });
    return getScan.get(result.lastInsertRowid);
  }

  function createUser({ email, passwordHash }) {
    if (typeof passwordHash !== 'string' || passwordHash.trim().length === 0) {
      throw new TypeError('A non-empty password hash is required.');
    }

    const result = insertUser.run({
      email: normalizeEmail(email),
      passwordHash,
    });
    return getUserById.get(result.lastInsertRowid);
  }

  function retrieveUserById(id) {
    return getUserById.get(id);
  }

  function retrieveUserByEmail(email) {
    return getUserByEmail.get(normalizeEmail(email));
  }

  function storeSession({ sessionId, sessionData, expiresAt }) {
    if (typeof sessionId !== 'string' || sessionId.trim().length === 0 || sessionId.trim().length > 256) {
      throw new TypeError('Session ID must contain between 1 and 256 characters.');
    }

    const normalizedSessionId = sessionId.trim();
    insertSession.run({
      sessionId: normalizedSessionId,
      sessionData: serializeSafeSessionData(sessionData),
      expiresAt: normalizeUtcTimestamp(expiresAt, 'Session expiry'),
    });
    return getSessionById.get(normalizedSessionId);
  }

  function retrieveSessionById(sessionId) {
    return getSessionById.get(sessionId);
  }

  function deleteExpiredSessions(now = new Date()) {
    return deleteExpiredSessionRows.run({ now: normalizeUtcTimestamp(now, 'Current time') }).changes;
  }

  function retrieveScanById(id) {
    return getScan.get(id);
  }

  function retrieveScans({ limit = 100, offset = 0 } = {}) {
    return listScans.all({ limit, offset });
  }

  function createFinding({
    scanId,
    ruleId,
    title,
    description,
    severity,
    evidence,
    recommendation,
    status = 'open',
  }) {
    const result = insertFinding.run({
      scanId,
      ruleId,
      title,
      description,
      severity,
      evidence,
      recommendation,
      status,
    });

    return db.prepare('SELECT * FROM findings WHERE id = ?').get(result.lastInsertRowid);
  }

  function retrieveFindingsForScan(scanId) {
    return getFindingsForScan.all(scanId);
  }

  function markScanRunning(scanId) {
    const result = markScanRunningStatement.run({ scanId });
    if (result.changes !== 1) {
      throw new Error(`Scan ${scanId} does not exist or is not pending.`);
    }
    return getScan.get(scanId);
  }

  function markScanFailed(scanId) {
    const result = markScanFailedStatement.run({ scanId });
    if (result.changes !== 1) {
      throw new Error(`Scan ${scanId} does not exist or cannot be marked failed.`);
    }
    return getScan.get(scanId);
  }

  function saveFindingsAndCompleteScan(scanId, findings) {
    return saveFindingsAndCompleteScanTransaction(scanId, findings);
  }

  function addRemediationNote(noteData) {
    return addRemediationNoteTransaction(noteData);
  }

  return {
    createUser,
    retrieveUserById,
    retrieveUserByEmail,
    storeSession,
    retrieveSessionById,
    deleteExpiredSessions,
    createScan,
    retrieveScanById,
    retrieveScans,
    createFinding,
    retrieveFindingsForScan,
    addRemediationNote,
    markScanRunning,
    markScanFailed,
    saveFindingsAndCompleteScan,
  };
}

module.exports = { createRepositories };
