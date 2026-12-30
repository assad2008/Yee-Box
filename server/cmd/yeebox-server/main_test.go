package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"yeebox/server/internal/testutil"
)

func TestVersionAndUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("version exit=%d", code)
	}
	if !strings.Contains(out.String(), "yeebox-server") || !strings.Contains(out.String(), "YB/1") {
		t.Fatalf("unexpected version output: %q", out.String())
	}
	out.Reset()
	errb.Reset()
	if code := run(nil, &out, &errb); code != 2 {
		t.Fatalf("no args exit=%d, want 2", code)
	}
	if !strings.Contains(errb.String(), "Usage:") {
		t.Fatalf("usage not printed: %q", errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"bogus"}, &out, &errb); code != 2 {
		t.Fatalf("unknown command exit=%d, want 2", code)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"check"}, &out, &errb); code != 2 {
		t.Fatalf("missing -config exit=%d, want 2", code)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"check", "-config", "x", "extra"}, &out, &errb); code != 2 {
		t.Fatalf("extra arg exit=%d, want 2", code)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"token"}, &out, &errb); code != 2 {
		t.Fatalf("token without new exit=%d, want 2", code)
	}
}

func TestTokenNewFormat(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"token", "new"}, &out, &errb); code != 0 {
		t.Fatalf("token new exit=%d stderr=%s", code, errb.String())
	}
	text := out.String()
	tokenRe := regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	hashRe := regexp.MustCompile(`^[0-9a-f]{64}$`)
	var tokens, hashes []string
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		line = strings.TrimSpace(line)
		if tokenRe.MatchString(line) {
			tokens = append(tokens, line)
		}
		if hashRe.MatchString(line) {
			hashes = append(hashes, line)
		}
	}
	if len(tokens) != 1 || len(hashes) != 1 {
		t.Fatalf("unexpected token new output:\n%s", text)
	}
	sum := sha256.Sum256([]byte(tokens[0]))
	if hashes[0] != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash does not match raw token")
	}
	// Two distinct runs produce distinct tokens.
	out.Reset()
	errb.Reset()
	if code := run([]string{"token", "new"}, &out, &errb); code != 0 {
		t.Fatal("second token new failed")
	}
	var tokens2 []string
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		line = strings.TrimSpace(line)
		if tokenRe.MatchString(line) {
			tokens2 = append(tokens2, line)
		}
	}
	if len(tokens2) != 1 || tokens2[0] == tokens[0] {
		t.Fatal("token new did not generate a fresh token")
	}
}

func writeCLIConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cert, err := testutil.WriteSelfSignedCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"listen":         "127.0.0.1:7443",
		"publicBind":     "127.0.0.1",
		"certFile":       cert.CertFile,
		"keyFile":        cert.KeyFile,
		"reservedPorts":  []any{22, 80, 443, 7443},
		"maxSessions":    8,
		"maxPending":     4,
		"maxQueued":      4,
		"queueTimeoutMs": 500,
		"devices": []any{
			map[string]any{
				"id":            "box-01",
				"enabled":       true,
				"tokenHashes":   []any{strings.Repeat("a", 64)},
				"portRanges":    []any{[]any{20000, 20009}},
				"sourceCidrs":   []any{"127.0.0.0/8"},
				"maxRules":      4,
				"maxSessions":   4,
				"maxPending":    2,
				"maxQueued":     2,
				"bandwidthKbps": 0,
			},
		},
	}
	b, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckValidAndInvalid(t *testing.T) {
	path := writeCLIConfig(t)
	var out, errb bytes.Buffer
	if code := run([]string{"check", "-config", path}, &out, &errb); code != 0 {
		t.Fatalf("check valid exit=%d stderr=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "config OK") {
		t.Fatalf("unexpected check output: %q", out.String())
	}
	out.Reset()
	errb.Reset()
	// Nonexistent file.
	if code := run([]string{"check", "-config", filepath.Join(t.TempDir(), "missing.json")}, &out, &errb); code != 1 {
		t.Fatalf("check missing exit=%d, want 1", code)
	}
	if !strings.Contains(errb.String(), "check failed") {
		t.Fatalf("missing error message: %q", errb.String())
	}
	// Placeholder example config must fail.
	example := filepath.Join("..", "..", "..", "deploy", "config.example.json")
	out.Reset()
	errb.Reset()
	if code := run([]string{"check", "-config", example}, &out, &errb); code != 1 {
		t.Fatalf("check example exit=%d, want 1 (stderr=%s)", code, errb.String())
	}
	// serve with invalid config fails with exit 1 before starting.
	out.Reset()
	errb.Reset()
	if code := run([]string{"serve", "-config", example}, &out, &errb); code != 1 {
		t.Fatalf("serve example exit=%d, want 1", code)
	}
}
