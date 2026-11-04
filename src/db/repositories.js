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
  };
}

module.exports = { createRepositories };
