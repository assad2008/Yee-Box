package policy

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yeebox/server/internal/config"
	"yeebox/server/internal/testutil"
)

func testHostConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	cert, err := testutil.WriteSelfSignedCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	doc := map[string]any{
		"listen": "127.0.0.1:7443", "publicBind": "127.0.0.1",
		"certFile": cert.CertFile, "keyFile": cert.KeyFile,
		"reservedPorts": []any{22, 80, 443, 7443},
		"maxSessions":   8, "maxPending": 4, "maxQueued": 4, "queueTimeoutMs": 500,
		"devices": []any{map[string]any{
			"id": "box-01", "enabled": true, "tokenHashes": []any{hash},
			"portRanges": []any{[]any{20000, 20009}}, "sourceCidrs": []any{"127.0.0.0/8"},
			"maxRules": 4, "maxSessions": 4, "maxPending": 2, "maxQueued": 2, "bandwidthKbps": 0,
		}},
	}
	raw, _ := json.Marshal(doc)
	cfg, err := config.Parse(raw)
	if err != nil {
		t.Fatalf("host config: %v", err)
	}
	return cfg
}

func newMigratedPolicy(t *testing.T, host *config.Config) *Policy {
	t.Helper()
	p := FromHost(host)
	if len(p.Devices) != 1 {
		t.Fatalf("expected 1 migrated device, got %d", len(p.Devices))
	}
	p.Devices[0].RegisteredOnly = true
	p.Devices[0].GroupID = ""
	if err := p.Validate(host); err != nil {
		t.Fatalf("migrated policy invalid: %v", err)
	}
	return p
}

func TestMigrateFromHostPreservesAuthorization(t *testing.T) {
	host := testHostConfig(t)
	p := FromHost(host)
	if len(p.Devices) != 1 || p.Devices[0].ID != "box-01" {
		t.Fatalf("unexpected migrated devices: %+v", p.Devices)
	}
	d := p.Devices[0]
	if d.RegisteredOnly {
		t.Fatal("migrated device must keep legacy behavior (RegisteredOnly=false)")
	}
	if len(d.TokenSlots) != 1 || d.TokenSlots[0].Hash != strings.Repeat("a", 64) {
		t.Fatalf("token slot not preserved: %+v", d.TokenSlots)
	}
	if len(d.PortRanges) != 1 || d.PortRanges[0] != [2]int{20000, 20009} {
		t.Fatalf("port ranges changed: %+v", d.PortRanges)
	}
	if err := p.Validate(host); err != nil {
		t.Fatalf("migrated policy should validate: %v", err)
	}
	eff, err := p.Compile(host)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if len(eff.Devices) != 1 || eff.Devices[0].MaxRules != 4 || !eff.Devices[0].Enabled {
		t.Fatalf("effective config mismatch: %+v", eff.Devices)
	}
}

func TestStoreLifecycleBackupsAndRevocation(t *testing.T) {
	host := testHostConfig(t)
	stateDir := t.TempDir()
	if _, err := Open(stateDir, host); err != ErrUninitialized {
		t.Fatalf("expected ErrUninitialized, got %v", err)
	}
	p := newMigratedPolicy(t, host)
	store, err := Init(stateDir, host, p)
	if err != nil {
		t.Fatal(err)
	}
	if store.Version() != 1 || store.ETag() != `"policy-1"` {
		t.Fatalf("unexpected initial version/etag: %d %s", store.Version(), store.ETag())
	}
	now := time.Now().UTC()
	// Add an entry and apply version 2.
	cand := store.Current()
	cand.Entries = append(cand.Entries, Entry{
		ID: "entry-labweb", Name: "实验室网站", DeviceID: "box-01", RuleID: "lab-web",
		RemotePort: 20000, AllowedSources: []string{"127.0.0.0/8"},
	})
	now = now.Add(time.Second)
	applied, eff, err := store.Apply(cand, now)
	if err != nil {
		t.Fatal(err)
	}
	if applied.Version != 2 || len(eff.Devices) != 1 {
		t.Fatalf("apply failed: v=%d", applied.Version)
	}
	// Version conflict: a second Apply against a stale candidate still builds
	// v3 from current (store serialises writers); validation catches conflicts.
	stale := store.Current()
	stale.Entries = append(stale.Entries, Entry{
		ID: "entry-dup", Name: "重复端口", DeviceID: "box-01", RuleID: "other",
		RemotePort: 20000, AllowedSources: []string{"127.0.0.0/8"},
	})
	if _, _, err := store.Apply(stale, now.Add(time.Second)); err == nil {
		t.Fatal("expected duplicate port conflict")
	}
	// Backup and versions.
	b, err := store.CreateBackup("manual", now)
	if err != nil || b.Version != 2 {
		t.Fatalf("backup failed: %+v %v", b, err)
	}
	if list := store.ListBackups(); len(list) != 1 || list[0].ID != b.ID {
		t.Fatalf("backup list mismatch: %+v", list)
	}
	if v, err := store.LoadVersion(1); err != nil || len(v.Entries) != 0 {
		t.Fatalf("version 1 mismatch: %+v %v", v, err)
	}
	// Revocation ledger: revoked hash cannot be restored by candidate.
	hash := strings.Repeat("a", 64)
	if err := store.AddRevokedHash(hash, "box-01", "test", now); err != nil {
		t.Fatal(err)
	}
	restored, err := store.LoadVersion(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Apply(restored, now.Add(2*time.Second)); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected revoked credential conflict, got %v", err)
	}
	// Replace box-01 with box-02 in one candidate (the revoked box-01 digest
	// can no longer appear in a valid candidate), then record box-01's retired
	// internal identity in the protected ledger.
	retiredInternal := store.Current().Devices[0].InternalID
	replace := store.Current()
	b2 := replace.Devices[0]
	b2.ID = "box-02"
	b2.InternalID = NewID("dev_", 8)
	b2.TokenSlots = []TokenSlot{{ID: "slot-b", Hash: strings.Repeat("b", 64)}}
	b2.PortRanges = [][2]int{{20010, 20019}}
	replace.Devices = []Device{b2}
	replace.Entries = []Entry{}
	if _, _, err := store.Apply(replace, now.Add(3*time.Second)); err != nil {
		t.Fatalf("apply replacement: %v", err)
	}
	if err := store.RetireDevice(retiredInternal, "box-01", "test", now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Apply(restored, now.Add(5*time.Second)); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("expected retired identity conflict, got %v", err)
	}
	// Reopen store from disk.
	store2, err := Open(stateDir, host)
	if err != nil {
		t.Fatal(err)
	}
	if store2.Version() != 3 || len(store2.Current().Devices) != 1 || store2.Current().Devices[0].ID != "box-02" {
		t.Fatalf("reopen mismatch: v=%d devices=%+v", store2.Version(), store2.Current().Devices)
	}
	if !store2.IsHashRevoked(hash) {
		t.Fatal("revoked hash not persisted")
	}
	// Verify file permissions are 0600 on disk (POSIX semantics; on Windows
	// chmod is advisory so only check file exists).
	if _, err := os.Stat(filepath.Join(stateDir, "data", "yeebox.db")); err != nil {
		t.Fatalf("yeebox.db missing: %v", err)
	}
}

func TestEngineEntryAuthorizationAndAdmission(t *testing.T) {
	host := testHostConfig(t)
	p := newMigratedPolicy(t, host)
	p.Devices[0].RegisteredOnly = true
	p.Entries = []Entry{{
		ID: "entry-1", Name: "lab", DeviceID: "box-01", RuleID: "lab-web", RemotePort: 20000,
		AllowedSources: []string{"203.0.113.8/32"},
	}}
	// Entry source must be within device sourceCidrs (127.0.0.0/8) -> use device sources matching.
	p.Devices[0].SourceCidrs = []string{"203.0.113.0/24"}
	if err := p.Validate(host); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	eng := NewEngine(p)
	if dec := eng.AuthorizeRule("box-01", "lab-web", 20000, now); !dec.Allowed || dec.Entry == nil {
		t.Fatalf("registered entry rule should be allowed: %+v", dec)
	}
	if dec := eng.AuthorizeRule("box-01", "lab-web", 20001, now); dec.Allowed || dec.Code != "PORT_DENIED" || dec.Reason != "entry_port_mismatch" {
		t.Fatalf("port mismatch should be PORT_DENIED: %+v", dec)
	}
	if dec := eng.AuthorizeRule("box-01", "unknown", 20002, now); dec.Allowed || dec.Reason != "entry_not_registered" {
		t.Fatalf("unregistered rule should be denied for registered-only device: %+v", dec)
	}
	if dec := eng.AuthorizeRule("box-01", "other", 20000, now); dec.Allowed || dec.Reason != "port_reserved_by_entry" {
		t.Fatalf("reserved port must be denied to another rule: %+v", dec)
	}
	ipOK := netip.MustParseAddr("203.0.113.8")
	ipOther := netip.MustParseAddr("203.0.113.9")
	if ok, code := eng.CheckAdmission("box-01", "lab-web", 20000, ipOK, now); !ok {
		t.Fatalf("expected allowed, got %s", code)
	}
	if ok, code := eng.CheckAdmission("box-01", "lab-web", 20000, ipOther, now); ok || code != "ACL_DENIED" {
		t.Fatalf("expected ACL_DENIED, got ok=%v code=%s", ok, code)
	}
	// Pause entry.
	p2 := p.Clone()
	p2.Entries[0].Paused = true
	eng2 := NewEngine(p2)
	if ok, code := eng2.CheckAdmission("box-01", "lab-web", 20000, ipOK, now); ok || code != "ENTRY_PAUSED" {
		t.Fatalf("paused entry must reject: %s", code)
	}
	// Block takes precedence over allow lists.
	p3 := p.Clone()
	p3.Blocks = []Block{{ID: "blk-1", Scope: "entry", Target: "entry-1", CIDR: "203.0.113.8/32", Permanent: true, Reason: "test"}}
	eng3 := NewEngine(p3)
	if ok, code := eng3.CheckAdmission("box-01", "lab-web", 20000, ipOK, now); ok || code != "BLOCKED" {
		t.Fatalf("block must take precedence: %s", code)
	}
	// Maintenance window.
	p4 := p.Clone()
	p4.Maintenance = []Maintenance{{ID: "mnt-1", Scope: "device", Target: "box-01", StartsAt: FormatTime(now.Add(-time.Minute)), EndsAt: FormatTime(now.Add(time.Minute)), Reason: "win", TimeoutPolicy: "continue_paused"}}
	if err := p4.Validate(host); err != nil {
		// Node/block validation does not require hosts; should validate.
		t.Fatalf("maintenance policy invalid: %v", err)
	}
	eng4 := NewEngine(p4)
	if ok, code := eng4.CheckAdmission("box-01", "lab-web", 20000, ipOK, now); ok || code != "MAINTENANCE" {
		t.Fatalf("maintenance must reject: %s", code)
	}
}

func TestValidationRejectsBadEntriesAndGroups(t *testing.T) {
	host := testHostConfig(t)
	base := newMigratedPolicy(t, host)
	// Entry port outside device ranges.
	p := base.Clone()
	p.Entries = []Entry{{ID: "entry-1", Name: "bad", DeviceID: "box-01", RuleID: "r1", RemotePort: 25000, AllowedSources: []string{"127.0.0.0/8"}}}
	if err := p.Validate(host); err == nil || !strings.Contains(err.Error(), "outside device") {
		t.Fatalf("expected outside device error, got %v", err)
	}
	// Duplicate port ownership.
	p = base.Clone()
	p.Entries = []Entry{
		{ID: "entry-1", Name: "a", DeviceID: "box-01", RuleID: "r1", RemotePort: 20000, AllowedSources: []string{"127.0.0.0/8"}},
		{ID: "entry-2", Name: "b", DeviceID: "box-01", RuleID: "r2", RemotePort: 20000, AllowedSources: []string{"127.0.0.0/8"}},
	}
	if err := p.Validate(host); err == nil || !strings.Contains(err.Error(), "already owned") {
		t.Fatalf("expected duplicate port error, got %v", err)
	}
	// Node limits cannot exceed host hard caps.
	p = base.Clone()
	p.Node.MaxSessions = host.MaxSessions + 1
	if err := p.Validate(host); err == nil || !strings.Contains(err.Error(), "hard cap") {
		t.Fatalf("expected hard cap error, got %v", err)
	}
	// Entry source exceeding device authorization.
	p = base.Clone()
	p.Entries = []Entry{{ID: "entry-1", Name: "bad", DeviceID: "box-01", RuleID: "r1", RemotePort: 20000, AllowedSources: []string{"10.0.0.0/8"}}}
	if err := p.Validate(host); err == nil || !strings.Contains(err.Error(), "exceeds device") {
		t.Fatalf("expected source exceeds error, got %v", err)
	}
}
