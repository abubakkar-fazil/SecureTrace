CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL CHECK (length(trim(target)) > 0),
  scan_type TEXT NOT NULL CHECK (scan_type IN ('website', 'source')),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'running', 'completed', 'failed')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  completed_at TEXT
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL,
  rule_id TEXT NOT NULL CHECK (length(trim(rule_id)) > 0),
  title TEXT NOT NULL CHECK (length(trim(title)) > 0),
  description TEXT NOT NULL,
  severity TEXT NOT NULL
    CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
  evidence TEXT NOT NULL,
  recommendation TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open'
    CHECK (status IN ('open', 'in_progress', 'fixed', 'verified')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS remediation_notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id INTEGER NOT NULL,
  note TEXT NOT NULL CHECK (length(trim(note)) > 0),
  previous_status TEXT
    CHECK (previous_status IS NULL OR previous_status IN ('open', 'in_progress', 'fixed', 'verified')),
  new_status TEXT NOT NULL
    CHECK (new_status IN ('open', 'in_progress', 'fixed', 'verified')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scans_status_created_at
  ON scans(status, created_at);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id
  ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_status_severity
  ON findings(status, severity);
CREATE INDEX IF NOT EXISTS idx_remediation_notes_finding_id
  ON remediation_notes(finding_id);
