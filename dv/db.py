import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, iterations INTEGER NOT NULL,
  salt TEXT NOT NULL, auth_salt BLOB NOT NULL, auth_hash BLOB NOT NULL,
  wrapped_key TEXT NOT NULL, recovery_hash TEXT NOT NULL, recovery_wrapped TEXT NOT NULL,
  public_key TEXT NOT NULL, wrapped_private_key TEXT NOT NULL,
  totp_secret BLOB, totp_enabled INTEGER DEFAULT 0, totp_step INTEGER DEFAULT 0,
  failures INTEGER DEFAULT 0, locked_until REAL DEFAULT 0,
  autolock INTEGER DEFAULT 5, last_backup REAL, last_verify REAL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS devices(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL, name TEXT, browser TEXT, os TEXT,
  first_seen REAL, last_seen REAL, ip TEXT);
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  created REAL, last_seen REAL, reauth_at REAL);
CREATE TABLE IF NOT EXISTS items(
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, id TEXT NOT NULL,
  data TEXT NOT NULL, revision INTEGER NOT NULL, created REAL, updated REAL,
  PRIMARY KEY(user_id, id));
CREATE TABLE IF NOT EXISTS item_versions(
  user_id TEXT NOT NULL, item_id TEXT NOT NULL, revision INTEGER NOT NULL,
  data TEXT NOT NULL, created REAL,
  FOREIGN KEY(user_id, item_id) REFERENCES items(user_id, id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS files(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  size INTEGER NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS mfa_recovery(
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, code_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL, severity TEXT NOT NULL, detail TEXT, ip TEXT, agent TEXT,
  created REAL, seen INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS shares(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  data TEXT NOT NULL, verifier_hash TEXT NOT NULL, salt TEXT, label TEXT NOT NULL,
  expires REAL NOT NULL, max_views INTEGER NOT NULL, views INTEGER DEFAULT 0,
  revoked INTEGER DEFAULT 0, created REAL);
CREATE TABLE IF NOT EXISTS share_log(
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  created REAL, ip TEXT, ok INTEGER);
CREATE TABLE IF NOT EXISTS emergency(
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  contact_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  wait_days INTEGER NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL,
  requested_at REAL, created REAL, UNIQUE(owner_id, contact_id));
CREATE TABLE IF NOT EXISTS rate(key TEXT PRIMARY KEY, started REAL, count INTEGER);
"""


class Database:
    def __init__(self, data_dir):
        os.makedirs(os.path.join(data_dir, "files"), mode=0o700, exist_ok=True)
        os.chmod(data_dir, 0o700)
        self.path = os.path.join(data_dir, "docvault.db")
        self.conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        os.chmod(self.path, 0o600)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA secure_delete=ON")
        self.conn.executescript(SCHEMA)
        # Columns added after the first release.
        if "key_version" not in [c["name"] for c in self.conn.execute("PRAGMA table_info(users)")]:
            self.conn.execute("ALTER TABLE users ADD COLUMN key_version INTEGER NOT NULL DEFAULT 1")

    # All SQL goes through these, always with bound parameters.
    def run(self, sql, *args):
        return self.conn.execute(sql, args).rowcount

    def one(self, sql, *args):
        return self.conn.execute(sql, args).fetchone()

    def all(self, sql, *args):
        return self.conn.execute(sql, args).fetchall()
