package storage

import (
	"database/sql"
	"testing"
)

func TestOpenMigratesV1ToV2DomainTables(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a pre-domain (user_version=1) database: old tables remain,
	// the new domain tables do not exist yet.
	if _, err := db.Exec(`DROP TABLE rule_domains; DROP TABLE device_bindings; PRAGMA user_version=1;`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("reopen/migrate: %v", err)
	}
	defer db.Close()
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 2 {
		t.Fatalf("user_version=%d err=%v, want 2", version, err)
	}
	var name string
	for _, table := range []string{"device_bindings", "rule_domains"} {
		err := db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name)
		if err != nil {
			if err == sql.ErrNoRows {
				t.Fatalf("missing migrated table %s", table)
			}
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO rule_domains(label,internal_id,rule_id,is_current,paused,created_at) VALUES('a','i','r',1,0,'x')`); err != nil {
		t.Fatalf("insert after migration: %v", err)
	}
	// Unique partial index permits only one current label per rule.
	if _, err := db.Exec(`INSERT INTO rule_domains(label,internal_id,rule_id,is_current,paused,created_at) VALUES('b','i','r',1,0,'x')`); err == nil {
		t.Fatal("duplicate current domain label accepted")
	}
}
