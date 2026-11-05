function createRepositories(db) {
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
