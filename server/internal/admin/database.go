package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"

	"yeebox/server/internal/storage"
)

func readRows[T any](db *sql.DB, q string, put func(*T), args ...any) error {
	rows, err := db.Query(q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		var t T
		if err := rows.Scan(&b); err != nil {
			return err
		}
		if err := json.Unmarshal(b, &t); err != nil {
			return err
		}
		put(&t)
	}
	return rows.Err()
}

func (s *Server) loadRecords() error {
	if err := readRows(s.db, "SELECT body FROM (SELECT * FROM operations ORDER BY created DESC LIMIT 1000) ORDER BY created", func(op *Operation) {
		s.operations[op.ID] = op
		s.opOrder = append(s.opOrder, op.ID)
	}); err != nil {
		return err
	}
	s.opSeq = uint64(len(s.operations))
	if err := readRows(s.db, "SELECT body FROM pending", func(pc *pendingChange) { s.pending[pc.ID] = pc }); err != nil {
		return err
	}
	if err := readRows(s.db, "SELECT body FROM (SELECT rowid AS seq,body FROM changes ORDER BY rowid DESC LIMIT 500) ORDER BY seq", func(ch *ChangeRecord) { s.changeHistory = append(s.changeHistory, ch) }); err != nil {
		return err
	}
	if err := readRows(s.db, "SELECT body FROM replay WHERE expires>?", func(rec *idempotencyRecord) { s.idem[rec.Key] = rec }, s.now().Unix()); err != nil {
		return err
	}
	return nil
}

// BackupDatabase creates a consistent standalone SQLite copy including WAL commits.
func BackupDatabase(dir, dest string) error {
	if _, err := os.Stat(storage.Path(dir)); err != nil {
		return err
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		return errors.New("destination must be a new file")
	}
	db, err := storage.Open(dir)
	if err != nil {
		return err
	}
	defer db.Close()
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	_, err = db.Exec("VACUUM INTO ?", dest)
	return err
}
