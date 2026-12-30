package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yeebox/server/internal/testutil"
)

type cliFixture struct {
	dir        string
	certFile   string
	hostPath   string
	adminPath  string
	stateDir   string
	policyPath string
}

func newCLIFixture(t *testing.T, adminMode string) *cliFixture {
	t.Helper()
	dir := t.TempDir()
	cert, err := testutil.WriteSelfSignedCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	policyPath := filepath.Join(stateDir, "data", "yeebox.db")
	hostDoc := map[string]any{
		"listen": "127.0.0.1:7443", "publicBind": "127.0.0.1",
		"certFile": cert.CertFile, "keyFile": cert.KeyFile,
		"reservedPorts": []any{22, 80, 443, 7443, 9443},
		"maxSessions":   8, "maxPending": 4, "maxQueued": 4, "queueTimeoutMs": 500,
		"devices": []any{map[string]any{
			"id": "box-01", "enabled": true, "tokenHashes": []any{strings.Repeat("a", 64)},
			"portRanges": []any{[]any{20000, 20009}}, "sourceCidrs": []any{"127.0.0.0/8"},
			"maxRules": 4, "maxSessions": 4, "maxPending": 2, "maxQueued": 2, "bandwidthKbps": 0,
		}},
	}
	hostRaw, _ := json.MarshalIndent(hostDoc, "", "  ")
	hostPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(hostPath, hostRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	adminDoc := map[string]any{
		"listen": "127.0.0.1:9443", "origin": "https://admin.yeebox.test:9443",
		"certFile": cert.CertFile, "keyFile": cert.KeyFile,
		"stateDir": stateDir, "mode": adminMode,
	}
	adminRaw, _ := json.MarshalIndent(adminDoc, "", "  ")
	adminPath := filepath.Join(dir, "admin.json")
	if err := os.WriteFile(adminPath, adminRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	return &cliFixture{dir: dir, certFile: cert.CertFile, hostPath: hostPath, adminPath: adminPath, stateDir: stateDir, policyPath: policyPath}
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCLIDBInitCheckAndAdminInit(t *testing.T) {
	fx := newCLIFixture(t, "manage")
	// Manage mode refuses legacy inline config without migration.
	code, _, errOut := runCLI(t, "check", "-config", fx.hostPath, "-admin-config", fx.adminPath)
	if code != 1 || !strings.Contains(errOut, "manage mode requires") {
		t.Fatalf("check legacy+manage code=%d err=%s", code, errOut)
	}
	// Initialize a node without any placeholder devices.
	hostRaw, _ := os.ReadFile(fx.hostPath)
	var hostDoc map[string]any
	_ = json.Unmarshal(hostRaw, &hostDoc)
	delete(hostDoc, "devices")
	hostDoc["policyFile"] = fx.policyPath
	newHost, _ := json.MarshalIndent(hostDoc, "", "  ")
	if err := os.WriteFile(fx.hostPath, newHost, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "db-init", "-config", fx.hostPath, "-admin-config", fx.adminPath)
	if code != 0 || !strings.Contains(out, "0 devices") {
		t.Fatalf("initialize: %s %s", out, errOut)
	}
	if code, _, _ := runCLI(t, "db-init", "-config", fx.hostPath, "-admin-config", fx.adminPath); code != 1 {
		t.Fatal("must reject repeated initialization")
	}
	code, out, errOut = runCLI(t, "check", "-config", fx.hostPath, "-admin-config", fx.adminPath)
	if code != 0 || !strings.Contains(out, "config OK") || !strings.Contains(out, "policyVersion=1") || !strings.Contains(out, "admin=127.0.0.1:9443") {
		t.Fatalf("check managed code=%d out=%s err=%s", code, out, errOut)
	}
	// Init first admin with username/password only (no client certificate).
	pwFile := filepath.Join(fx.dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("RootPassw0rd!2026\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI(t, "admin", "init", "-admin-config", fx.adminPath, "-username", "root", "-password-file", pwFile)
	if code != 0 || !strings.Contains(out, "admin created") {
		t.Fatalf("admin init code=%d out=%s err=%s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(fx.stateDir, "data", "yeebox.db")); err != nil {
		t.Fatalf("accounts file missing: %v", err)
	}
	// Second init refused; default password policy enforced.
	if code, _, _ := runCLI(t, "admin", "init", "-admin-config", fx.adminPath, "-username", "root2", "-password-file", pwFile); code != 1 {
		t.Fatalf("second admin init code=%d want 1", code)
	}
	// Invalid password rejected (too short) in a fresh fixture.
	fx2 := newCLIFixture(t, "manage")
	shortPw := filepath.Join(fx2.dir, "pw.txt")
	_ = os.WriteFile(shortPw, []byte("short\n"), 0o600)
	if code, _, _ := runCLI(t, "admin", "init", "-admin-config", fx2.adminPath, "-username", "root", "-password-file", shortPw); code != 1 {
		t.Fatalf("short password init code=%d want 1", code)
	}
	// Read-only legacy mode works without migration and reports readOnly.
	fxRO := newCLIFixture(t, "readOnly")
	code, out, errOut = runCLI(t, "check", "-config", fxRO.hostPath, "-admin-config", fxRO.adminPath)
	if code != 0 || !strings.Contains(out, "config OK") || !strings.Contains(out, "mode=readOnly") {
		t.Fatalf("check legacy readOnly code=%d out=%s err=%s", code, out, errOut)
	}
}
