package admin

import (
	"encoding/json"
	"testing"

	"yeebox/server/internal/testutil"
)

func TestConfigListenManagementEntry(t *testing.T) {
	dir := t.TempDir()
	cert, err := testutil.WriteSelfSignedCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"listen": "127.0.0.1:9443", "origin": "https://link.pubapp.dev",
		"certFile": cert.CertFile, "keyFile": cert.KeyFile,
		"stateDir": dir, "mode": "manage",
	}
	raw, _ := json.Marshal(doc)
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("loopback /boss config rejected: %v", err)
	}
	if cfg.ListenAddr.String() != "127.0.0.1:9443" || cfg.OriginURL.Host != "link.pubapp.dev" {
		t.Fatalf("unexpected parsed config: listen=%s origin=%s", cfg.ListenAddr, cfg.OriginURL.Host)
	}

	// The management listener stays loopback-only; public traffic is handled
	// by the reverse proxy (Nginx) in front of it.
	doc["listen"] = "0.0.0.0:443"
	raw, _ = json.Marshal(doc)
	if _, err := ParseConfig(raw); err == nil {
		t.Fatal("non-loopback listen must be rejected")
	}

	doc["listen"] = "127.0.0.1:9443"
	doc["origin"] = "http://link.pubapp.dev"
	raw, _ = json.Marshal(doc)
	if _, err := ParseConfig(raw); err == nil {
		t.Fatal("non-HTTPS origin must be rejected")
	}
}
