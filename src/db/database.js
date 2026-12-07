const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');

const schemaPath = path.join(__dirname, 'schema.sql');
const authMigrationPath = path.join(__dirname, 'migrations', '002_auth_foundation.sql');
const defaultDatabasePath = path.join(__dirname, '..', '..', 'data', 'securetrace.db');
const DATABASE_DIRECTORY_MODE = 0o700;
const DATABASE_FILE_MODE = 0o600;
const LATEST_SCHEMA_VERSION = 2;

function secureDatabasePath(databasePath) {
  if (process.platform === 'win32') {
    // Windows permissions are controlled by ACLs, not POSIX mode bits.
    return;
  }

  const directoryPath = path.dirname(databasePath);
  fs.mkdirSync(directoryPath, { recursive: true, mode: DATABASE_DIRECTORY_MODE });
  const directoryStat = fs.lstatSync(directoryPath);
  if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink()) {
    throw new Error('The SQLite database directory must be a regular directory, not a symbolic link.');
  }

  const isApplicationDataDirectory = path.resolve(directoryPath)
    === path.dirname(path.resolve(defaultDatabasePath));
  if (isApplicationDataDirectory) {
    fs.chmodSync(directoryPath, DATABASE_DIRECTORY_MODE);
  } else if ((directoryStat.mode & 0o077) !== 0) {
    throw new Error('A custom SQLite database directory must already have owner-only permissions.');
  }

  let fileStat;
  try {
    fileStat = fs.lstatSync(databasePath);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;

    try {
      const fileDescriptor = fs.openSync(databasePath, 'wx', DATABASE_FILE_MODE);
      fs.closeSync(fileDescriptor);
    } catch (createError) {
      // Another process may have created the database between lstat and open.
      if (createError.code !== 'EEXIST') throw createError;
    }
    fileStat = fs.lstatSync(databasePath);
  }

  if (!fileStat.isFile() || fileStat.isSymbolicLink() || fileStat.nlink > 1) {
    throw new Error('The SQLite database path must be a single-link regular file.');
  }

  fs.chmodSync(databasePath, DATABASE_FILE_MODE);
}

function openConnection(databasePath) {
  if (databasePath !== ':memory:') {
    secureDatabasePath(path.resolve(databasePath));
  }

  const db = new Database(databasePath);

  // SQLite disables foreign-key checks by default, so enable them per connection.
  db.pragma('foreign_keys = ON');
  return db;
}

function createDatabase(databasePath = defaultDatabasePath) {
  const resolvedPath = path.resolve(databasePath);
  fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });

  const db = openConnection(resolvedPath);
  try {
    runMigrations(db);
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function runMigrations(db) {
  const currentVersion = db.pragma('user_version', { simple: true });
  if (!Number.isInteger(currentVersion) || currentVersion < 0) {
    throw new Error('The SQLite database has an invalid schema version.');
  }
  if (currentVersion > LATEST_SCHEMA_VERSION) {
    throw new Error(`Database schema version ${currentVersion} is newer than supported version ${LATEST_SCHEMA_VERSION}.`);
  }

  const migrations = [
    { version: 1, path: schemaPath },
    { version: 2, path: authMigrationPath },
  ];

  for (const migration of migrations) {
    const sql = fs.readFileSync(migration.path, 'utf8');
    const applyMigration = db.transaction(() => {
      // Recheck while holding the write lock so concurrent application starts
      // cannot apply the same migration twice.
      const lockedVersion = db.pragma('user_version', { simple: true });
      if (lockedVersion > LATEST_SCHEMA_VERSION) {
        throw new Error(`Database schema version ${lockedVersion} is newer than supported version ${LATEST_SCHEMA_VERSION}.`);
      }
      if (lockedVersion >= migration.version) return;
      if (lockedVersion !== migration.version - 1) {
        throw new Error(`Cannot apply database migration ${migration.version} after version ${lockedVersion}.`);
      }

      db.exec(sql);
      db.pragma(`user_version = ${migration.version}`);
    });

    applyMigration.immediate();
  }
}

module.exports = {
  createDatabase,
  defaultDatabasePath,
  openConnection,
  DATABASE_DIRECTORY_MODE,
  DATABASE_FILE_MODE,
  LATEST_SCHEMA_VERSION,
  runMigrations,
};
