package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yeebox/server/internal/testutil"
)

func baseMap(certFile, keyFile string) map[string]any {
	return map[string]any{
		"listen":         "0.0.0.0:7443",
		"publicBind":     "0.0.0.0",
		"certFile":       certFile,
		"keyFile":        keyFile,
		"reservedPorts":  []any{22, 80, 443, 7443},
		"maxSessions":    64,
		"maxPending":     16,
		"maxQueued":      32,
		"queueTimeoutMs": 1500,
		"devices": []any{
			map[string]any{
				"id":            "box-01",
				"enabled":       true,
				"tokenHashes":   []any{strings.Repeat("a", 64)},
				"portRanges":    []any{[]any{18080, 18089}},
				"sourceCidrs":   []any{"203.0.113.8/32"},
				"maxRules":      10,
				"maxSessions":   4,
				"maxPending":    2,
				"maxQueued":     4,
				"bandwidthKbps": 4096,
			},
		},
	}
}

func cloneMap(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func dev(m map[string]any) map[string]any {
	return m["devices"].([]any)[0].(map[string]any)
}

func parseMap(m map[string]any) (*Config, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func setupCert(t *testing.T) (*testutil.CertResult, string) {
	t.Helper()
	dir := t.TempDir()
	c, err := testutil.WriteSelfSignedCert(dir)
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	return c, dir
}

func TestParseValidConfig(t *testing.T) {
	cert, _ := setupCert(t)
	cfg, err := parseMap(baseMap(cert.CertFile, cert.KeyFile))
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.ListenAddr != netip.MustParseAddrPort("0.0.0.0:7443") {
		t.Fatalf("ListenAddr = %v", cfg.ListenAddr)
	}
	if cfg.PublicBindAddr != netip.MustParseAddr("0.0.0.0") {
		t.Fatalf("PublicBindAddr = %v", cfg.PublicBindAddr)
	}
	if cfg.Certificate == nil || cfg.Certificate.Leaf == nil {
		t.Fatal("certificate not loaded")
	}
	d, ok := cfg.Device("box-01")
	if !ok {
		t.Fatal("device lookup failed")
	}
	if !d.Enabled || !d.AuthorizedPort(18080) || !d.AuthorizedPort(18089) || d.AuthorizedPort(18090) || d.AuthorizedPort(18079) {
		t.Fatal("port range logic wrong")
	}
	if !d.AllowsSourcePrefix(netip.MustParsePrefix("203.0.113.8/32")) {
		t.Fatal("source prefix not allowed")
	}
	if d.AllowsSourcePrefix(netip.MustParsePrefix("203.0.113.9/32")) {
		t.Fatal("unlisted source prefix allowed")
	}
	if !cfg.ReservesPort(7443) || cfg.ReservesPort(18080) {
		t.Fatal("ReservesPort logic wrong")
	}
	if cfg.SumMaxRules() != 10 || cfg.Budget() != DescriptorBudget(1, 10, 64, 32) || cfg.Budget() != 252 {
		t.Fatalf("budget = %d, sumMaxRules = %d", cfg.Budget(), cfg.SumMaxRules())
	}

	// Load from disk.
	path := filepath.Join(t.TempDir(), "config.json")
	b, _ := json.Marshal(baseMap(cert.CertFile, cert.KeyFile))
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg2, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, ok := cfg2.Device("box-01"); !ok {
		t.Fatal("loaded device missing")
	}
}

func TestParseBoundaryValid(t *testing.T) {
	cert, _ := setupCert(t)
	m := baseMap(cert.CertFile, cert.KeyFile)
	m["publicBind"] = "127.0.0.1"
	m["reservedPorts"] = []any{}
	m["maxSessions"] = 1
	m["maxPending"] = 1
	m["maxQueued"] = 0
	m["queueTimeoutMs"] = 0
	d := dev(m)
	d["enabled"] = false
	d["tokenHashes"] = []any{strings.Repeat("a", 64), strings.Repeat("b", 64)}
	d["portRanges"] = []any{[]any{1024, 1040}}
	d["maxRules"] = 16
	d["sourceCidrs"] = []any{"0.0.0.0/1", "203.0.113.8/32", "10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "127.0.0.0/8", "198.51.100.0/24", "100.64.0.0/10"}
	d["maxSessions"] = 1
	d["maxPending"] = 1
	d["maxQueued"] = 0
	d["bandwidthKbps"] = 0
	if _, err := parseMap(m); err != nil {
		t.Fatalf("boundary valid config rejected: %v", err)
	}
	// Authorized port count matches maxRules exactly.
	m2 := cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
	dev(m2)["portRanges"] = []any{[]any{20000, 20007}, []any{20010, 20011}}
	dev(m2)["maxRules"] = 10
	if _, err := parseMap(m2); err != nil {
		t.Fatalf("10 ports/10 rules rejected: %v", err)
	}
	// bandwidth upper boundary valid.
	for _, bw := range []any{0, 64, 100000} {
		m3 := cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
		dev(m3)["bandwidthKbps"] = bw
		if _, err := parseMap(m3); err != nil {
			t.Fatalf("bandwidth %v rejected: %v", bw, err)
		}
	}
}

func TestParseStrictJSONRejections(t *testing.T) {
	cert, _ := setupCert(t)
	validJSON, _ := json.Marshal(baseMap(cert.CertFile, cert.KeyFile))

	// Duplicate key.
	dup := strings.Replace(string(validJSON), `{`, `{"listen":"0.0.0.0:7443",`, 1)
	if _, err := Parse([]byte(dup)); err == nil {
		t.Error("duplicate key accepted")
	}
	// Trailing data.
	if _, err := Parse(append(append([]byte{}, validJSON...), []byte(" {}")...)); err == nil {
		t.Error("trailing data accepted")
	}
	// Unknown field top-level / nested.
	m := cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
	m["extra"] = 1
	if _, err := parseMap(m); err == nil {
		t.Error("unknown top-level field accepted")
	}
	m = cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
	dev(m)["extra"] = 1
	if _, err := parseMap(m); err == nil {
		t.Error("unknown device field accepted")
	}
	// Missing / null fields.
	for _, k := range []string{"listen", "publicBind", "certFile", "keyFile", "reservedPorts", "maxSessions", "maxPending", "maxQueued", "queueTimeoutMs", "devices"} {
		m = cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
		delete(m, k)
		if _, err := parseMap(m); err == nil {
			t.Errorf("missing %s accepted", k)
		}
		m = cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
		m[k] = nil
		if _, err := parseMap(m); err == nil {
			t.Errorf("null %s accepted", k)
		}
	}
	for _, k := range []string{"id", "enabled", "tokenHashes", "portRanges", "sourceCidrs", "maxRules", "maxSessions", "maxPending", "maxQueued", "bandwidthKbps"} {
		m = cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
		delete(dev(m), k)
		if _, err := parseMap(m); err == nil {
			t.Errorf("missing device.%s accepted", k)
		}
		m = cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
		dev(m)[k] = nil
		if _, err := parseMap(m); err == nil {
			t.Errorf("null device.%s accepted", k)
		}
	}
	// Wrong types / floats / overflow.
	m = cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
	m["maxSessions"] = "64"
	if _, err := parseMap(m); err == nil {
		t.Error("string maxSessions accepted")
	}
	m = cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
	dev(m)["enabled"] = "true"
	if _, err := parseMap(m); err == nil {
		t.Error("string enabled accepted")
	}
	raw := strings.Replace(string(validJSON), `"maxSessions":64`, `"maxSessions":64.0`, 1)
	if _, err := Parse([]byte(raw)); err == nil {
		t.Error("float maxSessions accepted")
	}
	raw = strings.Replace(string(validJSON), `"maxSessions":64`, `"maxSessions":4294967296`, 1)
	if _, err := Parse([]byte(raw)); err == nil {
		t.Error("overflow maxSessions accepted")
	}
	// Case-mismatched key.
	raw = strings.Replace(string(validJSON), `"publicBind"`, `"PublicBind"`, 1)
	if _, err := Parse([]byte(raw)); err == nil {
		t.Error("case-mismatched field accepted")
	}
}

func TestTopLevelFieldRejections(t *testing.T) {
	cert, _ := setupCert(t)
	cases := []struct {
		name string
		mu   func(m map[string]any)
	}{
		{"listen_hostname", func(m map[string]any) { m["listen"] = "localhost:7443" }},
		{"listen_ipv6", func(m map[string]any) { m["listen"] = "[::]:7443" }},
		{"listen_no_port", func(m map[string]any) { m["listen"] = "0.0.0.0" }},
		{"listen_port_zero", func(m map[string]any) { m["listen"] = "0.0.0.0:0" }},
		{"listen_port_big", func(m map[string]any) { m["listen"] = "0.0.0.0:70000" }},
		{"listen_port_leading_zero", func(m map[string]any) { m["listen"] = "0.0.0.0:07443" }},
		{"listen_service_name", func(m map[string]any) { m["listen"] = "0.0.0.0:https" }},
		{"listen_noncanonical_ip", func(m map[string]any) { m["listen"] = "127.000.0.1:7443" }},
		{"listen_4in6", func(m map[string]any) { m["listen"] = "[::ffff:127.0.0.1]:7443" }},
		{"publicbind_hostname", func(m map[string]any) { m["publicBind"] = "localhost" }},
		{"publicbind_with_port", func(m map[string]any) { m["publicBind"] = "127.0.0.1:80" }},
		{"publicbind_ipv6", func(m map[string]any) { m["publicBind"] = "::1" }},
		{"publicbind_4in6", func(m map[string]any) { m["publicBind"] = "::ffff:127.0.0.1" }},
		{"publicbind_multicast", func(m map[string]any) { m["publicBind"] = "224.0.0.1" }},
		{"publicbind_broadcast", func(m map[string]any) { m["publicBind"] = "255.255.255.255" }},
		{"certfile_missing", func(m map[string]any) { m["certFile"] = filepath.Join(t.TempDir(), "missing.pem") }},
		{"certfile_empty", func(m map[string]any) { m["certFile"] = "" }},
		{"keyfile_missing", func(m map[string]any) { m["keyFile"] = filepath.Join(t.TempDir(), "missing.pem") }},
		{"certfile_placeholder", func(m map[string]any) { m["certFile"] = "<cert>" }},
		{"reserved_dup", func(m map[string]any) { m["reservedPorts"] = []any{22, 22} }},
		{"reserved_zero", func(m map[string]any) { m["reservedPorts"] = []any{0} }},
		{"reserved_big", func(m map[string]any) { m["reservedPorts"] = []any{65536} }},
		{"maxsessions_zero", func(m map[string]any) { m["maxSessions"] = 0 }},
		{"maxsessions_big", func(m map[string]any) { m["maxSessions"] = 1025 }},
		{"maxpending_zero", func(m map[string]any) { m["maxPending"] = 0 }},
		{"maxpending_gt_sessions", func(m map[string]any) { m["maxPending"] = 65 }},
		{"maxqueued_neg", func(m map[string]any) { m["maxQueued"] = -1 }},
		{"maxqueued_gt_sessions", func(m map[string]any) { m["maxQueued"] = 65 }},
		{"queuetimeout_neg", func(m map[string]any) { m["queueTimeoutMs"] = -1 }},
		{"queuetimeout_big", func(m map[string]any) { m["queueTimeoutMs"] = 2001 }},
		{"devices_empty", func(m map[string]any) { m["devices"] = []any{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
			tc.mu(m)
			if _, err := parseMap(m); err == nil {
				t.Fatalf("mutation accepted")
			}
		})
	}
}

func TestCertificateRejections(t *testing.T) {
	cert1, dir := setupCert(t)
	cert2, err := testutil.WriteSelfSignedCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Mismatched cert/key pair.
	m := baseMap(cert1.CertFile, cert2.KeyFile)
	if _, err := parseMap(m); err == nil {
		t.Fatal("mismatched cert/key accepted")
	}
	// Garbage key file.
	badKey := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(badKey, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseMap(baseMap(cert1.CertFile, badKey)); err == nil {
		t.Fatal("garbage key accepted")
	}
	// Expired cert signed by its own key.
	expiredCert, expiredKey := writeExpiredCert(t, dir)
	if _, err := parseMap(baseMap(expiredCert, expiredKey)); err == nil {
		t.Fatal("expired certificate accepted")
	}
}

func writeExpiredCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "expired"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	cf := filepath.Join(dir, "expired-cert.pem")
	kf := filepath.Join(dir, "expired-key.pem")
	os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return cf, kf
}

func TestDeviceFieldRejections(t *testing.T) {
	cert, _ := setupCert(t)
	validHash := strings.Repeat("a", 64)
	cases := []struct {
		name string
		mu   func(m map[string]any)
	}{
		{"id_uppercase", func(m map[string]any) { dev(m)["id"] = "Box-01" }},
		{"id_empty", func(m map[string]any) { dev(m)["id"] = "" }},
		{"id_long", func(m map[string]any) { dev(m)["id"] = strings.Repeat("a", 33) }},
		{"id_bad_char", func(m map[string]any) { dev(m)["id"] = "box.01" }},
		{"duplicate_device", func(m map[string]any) {
			d := cloneMap(t, dev(m))
			m["devices"] = append(m["devices"].([]any), d)
		}},
		{"duplicate_device_other_range", func(m map[string]any) {
			d := cloneMap(t, dev(m))
			d["portRanges"] = []any{[]any{19000, 19009}}
			m["devices"] = append(m["devices"].([]any), d)
		}},
		{"tokens_empty", func(m map[string]any) { dev(m)["tokenHashes"] = []any{} }},
		{"tokens_three", func(m map[string]any) {
			dev(m)["tokenHashes"] = []any{validHash, strings.Repeat("b", 64), strings.Repeat("c", 64)}
		}},
		{"token_placeholder", func(m map[string]any) { dev(m)["tokenHashes"] = []any{"<替换为64位小写十六进制摘要>"} }},
		{"token_uppercase", func(m map[string]any) { dev(m)["tokenHashes"] = []any{strings.Repeat("A", 64)} }},
		{"token_short", func(m map[string]any) { dev(m)["tokenHashes"] = []any{strings.Repeat("a", 63)} }},
		{"token_duplicate", func(m map[string]any) { dev(m)["tokenHashes"] = []any{validHash, validHash} }},
		{"ports_empty", func(m map[string]any) { dev(m)["portRanges"] = []any{} }},
		{"ports_nine", func(m map[string]any) {
			var rs []any
			for i := 0; i < 9; i++ {
				lo := 20000 + i*2
				rs = append(rs, []any{lo, lo})
			}
			dev(m)["portRanges"] = rs
		}},
		{"port_lo_gt_hi", func(m map[string]any) { dev(m)["portRanges"] = []any{[]any{18089, 18080}} }},
		{"port_below_1024", func(m map[string]any) { dev(m)["portRanges"] = []any{[]any{1023, 2000}} }},
		{"port_above_65535", func(m map[string]any) { dev(m)["portRanges"] = []any{[]any{18080, 65536}} }},
		{"port_wrong_shape", func(m map[string]any) { dev(m)["portRanges"] = []any{[]any{18080}} }},
		{"port_overlap", func(m map[string]any) { dev(m)["portRanges"] = []any{[]any{18080, 18089}, []any{18085, 18090}} }},
		{"port_reserved_intersect", func(m map[string]any) { dev(m)["portRanges"] = []any{[]any{443, 500}} }},
		{"port_listen_intersect", func(m map[string]any) { dev(m)["portRanges"] = []any{[]any{7440, 7450}} }},
		{"sources_empty", func(m map[string]any) { dev(m)["sourceCidrs"] = []any{} }},
		{"sources_nine", func(m map[string]any) {
			var cs []any
			for i := 0; i < 9; i++ {
				cs = append(cs, fmt.Sprintf("203.0.113.%d/32", i+1))
			}
			dev(m)["sourceCidrs"] = cs
		}},
		{"source_not_cidr", func(m map[string]any) { dev(m)["sourceCidrs"] = []any{"203.0.113.8"} }},
		{"source_noncanonical_mask", func(m map[string]any) { dev(m)["sourceCidrs"] = []any{"203.0.113.8/24"} }},
		{"source_slash0", func(m map[string]any) { dev(m)["sourceCidrs"] = []any{"0.0.0.0/0"} }},
		{"source_ipv6", func(m map[string]any) { dev(m)["sourceCidrs"] = []any{"2001:db8::/32"} }},
		{"source_4in6", func(m map[string]any) { dev(m)["sourceCidrs"] = []any{"::ffff:203.0.113.8/128"} }},
		{"source_duplicate", func(m map[string]any) { dev(m)["sourceCidrs"] = []any{"203.0.113.8/32", "203.0.113.8/32"} }},
		{"maxrules_zero", func(m map[string]any) { dev(m)["maxRules"] = 0 }},
		{"maxrules_gt_ports", func(m map[string]any) { dev(m)["maxRules"] = 11 }},
		{"maxrules_gt_16", func(m map[string]any) {
			dev(m)["portRanges"] = []any{[]any{18080, 18100}}
			dev(m)["maxRules"] = 17
		}},
		{"maxsessions_zero", func(m map[string]any) { dev(m)["maxSessions"] = 0 }},
		{"maxsessions_gt_4", func(m map[string]any) { dev(m)["maxSessions"] = 5 }},
		{"maxpending_zero", func(m map[string]any) { dev(m)["maxPending"] = 0 }},
		{"maxpending_gt_sessions", func(m map[string]any) { dev(m)["maxPending"] = 5 }},
		{"maxqueued_neg", func(m map[string]any) { dev(m)["maxQueued"] = -1 }},
		{"maxqueued_gt_sessions", func(m map[string]any) { dev(m)["maxQueued"] = 5 }},
		{"bandwidth_low", func(m map[string]any) { dev(m)["bandwidthKbps"] = 63 }},
		{"bandwidth_one", func(m map[string]any) { dev(m)["bandwidthKbps"] = 1 }},
		{"bandwidth_high", func(m map[string]any) { dev(m)["bandwidthKbps"] = 100001 }},
		{"bandwidth_neg", func(m map[string]any) { dev(m)["bandwidthKbps"] = -64 }},
		{"port_ranges_wrong_type", func(m map[string]any) { dev(m)["portRanges"] = "18080-18089" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
			tc.mu(m)
			if _, err := parseMap(m); err == nil {
				t.Fatalf("mutation accepted")
			}
		})
	}
	// Device maxSessions must not exceed node maxSessions.
	m := cloneMap(t, baseMap(cert.CertFile, cert.KeyFile))
	m["maxSessions"] = 2
	m["maxPending"] = 2
	m["maxQueued"] = 2
	dev(m)["maxSessions"] = 3
	dev(m)["maxPending"] = 2
	dev(m)["maxQueued"] = 2
	if _, err := parseMap(m); err == nil {
		t.Fatal("device maxSessions > node maxSessions accepted")
	}
}

func TestDescriptorBudget(t *testing.T) {
	if got := DescriptorBudget(3, 20, 64, 32); got != 1+3+20+2*64+32+16+64 {
		t.Fatalf("DescriptorBudget = %d", got)
	}
	cert, _ := setupCert(t)
	cfg, err := parseMap(baseMap(cert.CertFile, cert.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkBudget(cfg, uint64(cfg.Budget())); err != nil {
		t.Fatalf("budget at limit rejected: %v", err)
	}
	if err := checkBudget(cfg, uint64(cfg.Budget()-1)); err == nil {
		t.Fatal("budget over limit accepted")
	}
}

func TestExampleConfigFailsPlaceholder(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "config.example.json")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skip("deploy/config.example.json not present yet")
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err == nil {
		t.Fatal("deploy/config.example.json must fail validation due to placeholder token hash")
	}
}

func TestReloadPolicyFieldsAccessible(t *testing.T) {
	// Ensure Devices slice is safe to reference from config after parse.
	cert, _ := setupCert(t)
	cfg, err := parseMap(baseMap(cert.CertFile, cert.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	d := &cfg.Devices[0]
	d.MaxRules = 5
	if cfg.Devices[0].MaxRules != 5 {
		t.Fatal("devices slice not addressable")
	}
}
