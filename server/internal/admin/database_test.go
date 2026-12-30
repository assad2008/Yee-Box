package admin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"yeebox/server/internal/policy"
	"yeebox/server/internal/session"
	"yeebox/server/internal/storage"
	"yeebox/server/internal/telemetry"
)

func TestSQLiteRestartBackupAndInterval(t *testing.T) {
	env := newTestEnv(t)
	s := env.server
	if code, _ := env.login("admin", testPassword, nil); code != 200 {
		t.Fatal("login", code)
	}
	code, node := env.do("GET", "/api/v1/node", nil, nil)
	meta, ok := node["storage"].(map[string]any)
	if code != 200 || !ok || meta["engine"] != "SQLite" || meta["journal"] != "WAL" {
		t.Fatal("SQLite metadata", code, meta)
	}
	code, body := env.previewApply(map[string]any{"type": "entry.create", "entry": map[string]any{
		"name": "demo", "deviceId": "box-01", "ruleId": "lab-web", "remotePort": 20000, "allowedSources": []string{"127.0.0.0/8"}, "sessionCap": 1, "bandwidthCapKbps": 64,
	}}, "")
	if code != 202 {
		t.Fatal(code, body)
	}
	p := s.store.Current()
	e := p.Entries[0]
	d := p.Devices[0]
	if e.SessionCap != 1 || e.BandwidthCap != 64 {
		t.Fatalf("caps lost: %+v", e)
	}
	now := time.Now().UTC()
	for i, at := range []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Minute)} {
		if _, err := s.db.Exec("INSERT INTO usage VALUES(?,?,?,?,?,?)", at.UnixNano(), d.InternalID, d.GroupID, e.ID, 10+i, 2); err != nil {
			t.Fatal(err)
		}
	}
	for period, want := range map[string]float64{"1h": 11, "24h": 21} {
		code, out := env.do("GET", "/api/v1/traffic?range="+period+"&entryId="+e.ID, nil, nil)
		if code != 200 || out["summary"].(map[string]any)["bytesUp"] != want || len(out["rankings"].(map[string]any)["byDevice"].([]any)) != 1 {
			t.Fatalf("interval %s: %v", period, out)
		}
	}
	hist := session.HistoryEntry{Ref: "s_test", DeviceID: d.ID, RuleID: e.RuleID, ClosedAt: now, BytesUp: 11}
	b, _ := json.Marshal(hist)
	if _, err := s.db.Exec("INSERT INTO connections(ref,closed,identity,grp,body) VALUES(?,?,?,?,?)", hist.Ref, now.UnixNano(), d.InternalID, d.GroupID, b); err != nil {
		t.Fatal(err)
	}
	s.telemetry.RaiseSecurityEvent("db-test", "test", now)
	s.idempotencyStore("test-key", "user", "digest", 202, map[string]any{"operationId": "op_test", "secrets": "must not persist"}, now)
	s.CollectNow()
	dir := t.TempDir()
	dest := storage.Path(dir)
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		t.Fatal(err)
	}
	if err := BackupDatabase(s.cfg.StateDir, dest); err != nil {
		t.Fatal(err)
	}
	if err := BackupDatabase(s.cfg.StateDir, dest); err == nil {
		t.Fatal("overwrote a backup")
	}
	store, err := policy.Open(dir, env.hostCfg)
	if err != nil {
		t.Fatal(err)
	}
	if store.Version() != 2 {
		t.Fatal("unexpected version")
	}
	accounts, err := OpenAccounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	acc, ok := accounts.GetByUsername("admin")
	if !ok || !VerifyPassword(acc.PasswordHash, testPassword) {
		t.Fatal("account not restored")
	}
	copyServer := &Server{db: accounts.db, now: time.Now, idem: map[string]*idempotencyRecord{}, operations: map[string]*Operation{}, pending: map[string]*pendingChange{}}
	if err := copyServer.loadRecords(); err != nil {
		t.Fatal(err)
	}
	if len(copyServer.operations) == 0 || len(copyServer.changeHistory) == 0 || copyServer.idem["test-key"] == nil || copyServer.idem["test-key"].Body["secrets"] != nil {
		t.Fatal("record restore failed")
	}
	if got := copyServer.history(acc, p, time.Time{}, time.Time{}, "s_test"); len(got) != 1 || got[0].BytesUp != 11 {
		t.Fatal("connection not restored")
	}
	tel := telemetry.New(time.Now)
	if err := tel.Restore(accounts.db); err != nil {
		t.Fatal(err)
	}
	if len(tel.Samples()) == 0 || len(tel.Alerts("", "", 500)) == 0 {
		t.Fatal("telemetry missing after restart")
	}
	var okDB string
	if err := accounts.db.QueryRow("PRAGMA integrity_check").Scan(&okDB); err != nil || okDB != "ok" {
		t.Fatal("integrity", okDB, err)
	}
}

func TestSQLiteConnectionDeltas(t *testing.T) {
	env := newTestEnv(t)
	s := env.server
	s.collectMu.Lock()
	defer s.collectMu.Unlock()
	p := s.store.Current()
	d := p.Devices[0]
	acc, _ := env.accounts.GetByUsername("admin")
	now := time.Now().UTC()
	for i, total := range []int64{10, 15, 18} {
		at := now.Add(time.Duration(i) * time.Second)
		obs := &telemetry.Observation{At: at}
		var live []session.SessionInfo
		var closed []session.HistoryEntry
		if i < 2 {
			live = []session.SessionInfo{{Ref: "s_delta", DeviceID: d.ID, BytesUp: total}}
		} else {
			closed = []session.HistoryEntry{{Ref: "s_delta", DeviceID: d.ID, ClosedAt: at, BytesUp: total},
				{Ref: "s_short", DeviceID: d.ID, ClosedAt: at, BytesDown: 7}}
		}
		if err := s.saveAccounting(obs, live, closed, 0, false); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.usageRows(acc, p, now, now.Add(2*time.Second), d.ID, "", "")
	if err != nil || len(rows) != 1 || rows[usageKey{d.ID, d.GroupID, ""}] != (bytePair{18, 7}) {
		t.Fatal("incorrect interval increments", rows, err)
	}
	if got := s.history(acc, p, now, now.Add(2*time.Second), ""); len(got) != 2 {
		t.Fatal("expected both closed connections", got)
	}
}
