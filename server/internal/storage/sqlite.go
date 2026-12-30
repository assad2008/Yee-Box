// Package storage owns the SQLite schema shared by policy and management.
// Runtime traffic never performs SQL on the relay goroutines.
package storage

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

func Path(dir string) string { return filepath.Join(dir, "data", "yeebox.db") }

const schemaV2 = `
CREATE TABLE IF NOT EXISTS maintenance_results(window TEXT PRIMARY KEY, result TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policy_versions(version INTEGER PRIMARY KEY, updated TEXT NOT NULL, body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS policy_head(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL REFERENCES policy_versions(version), ledger BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY, created INTEGER NOT NULL, body BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS operation_time ON operations(created);
CREATE TABLE IF NOT EXISTS changes(id TEXT PRIMARY KEY, body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS replay(key TEXT PRIMARY KEY, expires INTEGER NOT NULL, body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS connections(seq INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE, closed INTEGER NOT NULL, identity TEXT NOT NULL, grp TEXT NOT NULL, body BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS connection_time ON connections(closed);
CREATE TABLE IF NOT EXISTS usage(at INTEGER NOT NULL, identity TEXT NOT NULL, grp TEXT NOT NULL, entry TEXT NOT NULL, up INTEGER NOT NULL, down INTEGER NOT NULL, PRIMARY KEY(at,identity,grp,entry)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS samples(at INTEGER PRIMARY KEY, body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS notification_state(id INTEGER PRIMARY KEY, body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS buckets(tier TEXT, at INTEGER, body BLOB NOT NULL, PRIMARY KEY(tier,at)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_bindings(
  internal_id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL UNIQUE,
  bound_at TEXT NOT NULL,
  last_reported_at TEXT
);
CREATE TABLE IF NOT EXISTS rule_domains(
  label TEXT PRIMARY KEY,
  internal_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  is_current INTEGER NOT NULL DEFAULT 0,
  paused INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS rule_domains_current
  ON rule_domains(internal_id, rule_id) WHERE is_current=1;
PRAGMA user_version=2;
`

const migrationV1ToV2 = `
CREATE TABLE IF NOT EXISTS device_bindings(
  internal_id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL UNIQUE,
  bound_at TEXT NOT NULL,
  last_reported_at TEXT
);
CREATE TABLE IF NOT EXISTS rule_domains(
  label TEXT PRIMARY KEY,
  internal_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  is_current INTEGER NOT NULL DEFAULT 0,
  paused INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS rule_domains_current
  ON rule_domains(internal_id, rule_id) WHERE is_current=1;
PRAGMA user_version=2;
`

func Open(dir string) (*sql.DB, error) {
	if dir == "" {
		return nil, fmt.Errorf("empty stateDir")
	}
	path, err := filepath.Abs(Path(dir))
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p, RawQuery: "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)&_txlock=immediate"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var v int
	if err = db.QueryRow("PRAGMA user_version").Scan(&v); err == nil && v > 2 {
		err = fmt.Errorf("unsupported SQLite schema %d", v)
	}
	if err == nil && v == 0 {
		if _, err = db.Exec("PRAGMA journal_mode=WAL"); err == nil {
			err = Write(db, func(tx *sql.Tx) error { _, e := tx.Exec(schemaV2); return e })
		}
	} else if err == nil && v == 1 {
		if _, err = db.Exec("PRAGMA journal_mode=WAL"); err == nil {
			err = Write(db, func(tx *sql.Tx) error { _, e := tx.Exec(migrationV1ToV2); return e })
		}
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	// Short-lived CLI commands and store tests should not pin files on Windows.
	db.SetMaxIdleConns(0)
	return db, nil
}

func Write(db *sql.DB, f func(*sql.Tx) error) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = f(tx); err != nil {
		return err
	}
	return tx.Commit()
}
