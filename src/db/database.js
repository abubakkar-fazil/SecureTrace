const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');

const schemaPath = path.join(__dirname, 'schema.sql');
const defaultDatabasePath = path.join(__dirname, '..', '..', 'data', 'securetrace.db');

function openConnection(databasePath) {
  const db = new Database(databasePath);

  // SQLite disables foreign-key checks by default, so enable them per connection.
  db.pragma('foreign_keys = ON');
  return db;
}

function createDatabase(databasePath = defaultDatabasePath) {
  const resolvedPath = path.resolve(databasePath);
  fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });

  const db = openConnection(resolvedPath);
  const schema = fs.readFileSync(schemaPath, 'utf8');
  db.exec(schema);

  return db;
}

module.exports = {
  createDatabase,
  defaultDatabasePath,
  openConnection,
};
