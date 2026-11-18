const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const gitignorePath = path.join(__dirname, '..', '.gitignore');

test('Git ignore rules cover SQLite databases and journal, WAL, and shared-memory sidecars', () => {
  const rules = new Set(fs.readFileSync(gitignorePath, 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean));

  for (const rule of [
    '*.sqlite', '*.sqlite3', '*.db',
    '*.sqlite-journal', '*.sqlite-wal', '*.sqlite-shm', '*.sqlite-mj*',
    '*.sqlite3-journal', '*.sqlite3-wal', '*.sqlite3-shm', '*.sqlite3-mj*',
    '*.db-journal', '*.db-wal', '*.db-shm', '*.db-mj*',
  ]) {
    assert.ok(rules.has(rule), `expected .gitignore to include ${rule}`);
  }

  assert.equal(rules.has('src/**'), false, 'database rules must not ignore source files');
});
