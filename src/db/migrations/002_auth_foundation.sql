CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL COLLATE NOCASE UNIQUE
    CHECK (
      length(trim(email)) > 0
      AND CAST(email AS BLOB) = CAST(lower(trim(email)) AS BLOB)
    ),
  password_hash TEXT NOT NULL CHECK (length(trim(password_hash)) > 0),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE sessions (
  session_id TEXT PRIMARY KEY NOT NULL
    CHECK (length(trim(session_id)) BETWEEN 1 AND 256),
  session_data TEXT NOT NULL
    CHECK (
      CASE
        WHEN json_valid(session_data) THEN json_type(session_data) = 'object'
        ELSE 0
      END
    ),
  expires_at TEXT NOT NULL
    CHECK (
      length(expires_at) = 24
      AND expires_at GLOB '????-??-??T??:??:??.???Z'
      AND strftime('%Y-%m-%dT%H:%M:%fZ', expires_at) = expires_at
    )
);

CREATE INDEX idx_sessions_expires_at ON sessions(expires_at);

ALTER TABLE scans
  ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX idx_scans_user_id ON scans(user_id);

CREATE TRIGGER sessions_reject_password_fields_insert
BEFORE INSERT ON sessions
BEGIN
  SELECT CASE WHEN EXISTS (
    SELECT 1
    FROM json_tree(NEW.session_data)
    WHERE key IS NOT NULL
      AND (
        instr(lower(CAST(key AS TEXT)), 'password') > 0
        OR lower(CAST(key AS TEXT)) IN ('passwd', 'passhash')
      )
  ) THEN RAISE(ABORT, 'session data cannot contain password fields') END;
END;

CREATE TRIGGER sessions_reject_password_fields_update
BEFORE UPDATE OF session_data ON sessions
BEGIN
  SELECT CASE WHEN EXISTS (
    SELECT 1
    FROM json_tree(NEW.session_data)
    WHERE key IS NOT NULL
      AND (
        instr(lower(CAST(key AS TEXT)), 'password') > 0
        OR lower(CAST(key AS TEXT)) IN ('passwd', 'passhash')
      )
  ) THEN RAISE(ABORT, 'session data cannot contain password fields') END;
END;
