package admin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yeebox/server/internal/app"
	"yeebox/server/internal/audit"
	"yeebox/server/internal/config"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/telemetry"
	"yeebox/server/internal/testutil"
)

type testPKI struct {
	caPEM          []byte
	serverCertPEM  []byte
	serverKeyPEM   []byte
	client1CertPEM []byte
	client1KeyPEM  []byte
	client2CertPEM []byte
	client2KeyPEM  []byte
	client1FP      string
	client2FP      string
	serverCertPath string
	serverKeyPath  string
	caPath         string
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustPEM(t *testing.T, certDER []byte, key *ecdsa.PrivateKey) ([]byte, []byte) {
	t.Helper()
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

func issueCert(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, dnsNames []string, ips []net.IP, eku []x509.ExtKeyUsage, isCA bool) ([]byte, []byte, *x509.Certificate) {
	t.Helper()
	key := mustKey(t)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * 365 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: eku, DNSNames: dnsNames, IPAddresses: ips,
		BasicConstraintsValid: true, IsCA: isCA,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := mustPEM(t, der, key)
	return certPEM, keyPEM, leaf
}

func newTestPKI(t *testing.T, dir string) *testPKI {
	t.Helper()
	caKey := mustKey(t)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "YeeBox Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM, _ := mustPEM(t, caDER, caKey)

	serverCertPEM, serverKeyPEM, _ := issueCert(t, caCert, caKey, "admin.yeebox.test",
		[]string{"admin.yeebox.test", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")},
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false)
	c1PEM, c1Key, c1Leaf := issueCert(t, caCert, caKey, "admin-one", nil, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, false)
	c2PEM, c2Key, c2Leaf := issueCert(t, caCert, caKey, "admin-two", nil, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, false)
	p := &testPKI{
		caPEM: caPEM, serverCertPEM: serverCertPEM, serverKeyPEM: serverKeyPEM,
		client1CertPEM: c1PEM, client1KeyPEM: c1Key, client2CertPEM: c2PEM, client2KeyPEM: c2Key,
		client1FP: FingerprintCert(c1Leaf.Raw), client2FP: FingerprintCert(c2Leaf.Raw),
	}
	p.serverCertPath = filepath.Join(dir, "server.crt")
	p.serverKeyPath = filepath.Join(dir, "server.key")
	p.caPath = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(p.serverCertPath, serverCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.serverKeyPath, serverKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type testEnv struct {
	t          *testing.T
	dir        string
	pki        *testPKI
	hostCfg    *config.Config
	adminCfg   *Config
	store      *policy.Store
	accounts   *Accounts
	audit      *audit.Log
	app        *app.App
	server     *Server
	adminPort  int
	baseURL    string
	origin     string
	httpClient *http.Client
	csrf       string
	sessionID  string
	username   string
}

const testPassword = "AdminPassw0rd!2026"

func newTestEnv(t *testing.T, opts ...func(*testEnvSetup)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	pki := newTestPKI(t, dir)
	accessPort, err := testutil.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	adminPort, err := testutil.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	hostDoc := map[string]any{
		"listen": fmt.Sprintf("127.0.0.1:%d", accessPort), "publicBind": "127.0.0.1",
		"certFile": pki.serverCertPath, "keyFile": pki.serverKeyPath,
		"reservedPorts": []any{22, 80, 443, accessPort, adminPort},
		"maxSessions":   8, "maxPending": 4, "maxQueued": 4, "queueTimeoutMs": 500,
		"devices": []any{map[string]any{
			"id": "box-01", "enabled": true, "tokenHashes": []any{strings.Repeat("a", 64)},
			"portRanges": []any{[]any{20000, 20029}}, "sourceCidrs": []any{"127.0.0.0/8"},
			"maxRules": 4, "maxSessions": 4, "maxPending": 2, "maxQueued": 2, "bandwidthKbps": 0,
		}},
	}
	hostRaw, _ := json.Marshal(hostDoc)
	hostCfg, err := config.Parse(hostRaw)
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	cand := policy.FromHost(hostCfg)
	cand.Devices[0].RegisteredOnly = true
	store, err := policy.Init(stateDir, hostCfg, cand)
	if err != nil {
		t.Fatal(err)
	}
	eff, err := store.Effective(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	application, err := app.New(eff, app.Options{Logger: logger, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	application.SetDomainStore(store)
	application.SetPolicyEngine(store.Engine())
	if err := application.Start(); err != nil {
		t.Fatal(err)
	}
	adminDoc := map[string]any{
		"listen":   fmt.Sprintf("127.0.0.1:%d", adminPort),
		"origin":   fmt.Sprintf("https://admin.yeebox.test:%d", adminPort),
		"certFile": pki.serverCertPath, "keyFile": pki.serverKeyPath,
		"stateDir": stateDir, "mode": "manage",
	}
	adminRaw, _ := json.Marshal(adminDoc)
	adminCfg, err := ParseConfig(adminRaw)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := OpenAccounts(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InitFirstAdmin(accounts, "admin", "管理员", testPassword); err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	tel := telemetry.New(time.Now)
	env := &testEnv{
		t: t, dir: dir, pki: pki, hostCfg: hostCfg, adminCfg: adminCfg, store: store,
		accounts: accounts, audit: auditLog, app: application, adminPort: adminPort,
		baseURL:  fmt.Sprintf("https://admin.yeebox.test:%d", adminPort),
		origin:   fmt.Sprintf("https://admin.yeebox.test:%d", adminPort),
		username: "admin",
	}
	env.origin = env.baseURL
	server, err := New(Deps{Config: adminCfg, App: application, Store: store, Audit: auditLog, Telemetry: tel, Accounts: accounts, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	env.server = server
	for _, opt := range opts {
		opt(&testEnvSetup{env: env, pki: pki, dir: dir})
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	env.httpClient = env.newHTTPClient(pki.client1CertPEM, pki.client1KeyPEM)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
		application.Shutdown()
		auditLog.Close()
	})
	return env
}

type testEnvSetup struct {
	env *testEnv
	pki *testPKI
	dir string
}

func (e *testEnv) newHTTPClient(certPEM, keyPEM []byte) *http.Client {
	e.t.Helper()
	tlsCfg := &tls.Config{
		RootCAs: x509.NewCertPool(), ServerName: "admin.yeebox.test", MinVersion: tls.VersionTLS12,
	}
	tlsCfg.RootCAs.AppendCertsFromPEM(e.pki.caPEM)
	if len(certPEM) > 0 || len(keyPEM) > 0 {
		cp, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			e.t.Fatal(err)
		}
		tlsCfg.Certificates = []tls.Certificate{cp}
	}
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", e.adminPort))
		},
	}
	return &http.Client{Transport: tr, Jar: jar, Timeout: 15 * time.Second}
}

func (e *testEnv) login(username, password string, client *http.Client) (int, map[string]any) {
	e.t.Helper()
	if client == nil {
		client = e.newHTTPClient(e.pki.client1CertPEM, e.pki.client1KeyPEM)
	}
	status, body := e.doWith(client, http.MethodPost, "/api/v1/auth/login", map[string]any{"username": username, "password": password}, nil, "")
	if status == http.StatusOK {
		e.httpClient = client
		e.csrf, _ = body["csrfToken"].(string)
		e.username = username
		if sid, ok := body["sessionId"].(string); ok {
			e.sessionID = sid
		}
	}
	return status, body
}

func (e *testEnv) do(method, path string, body any, headers map[string]string) (int, map[string]any) {
	return e.doWith(e.httpClient, method, path, body, headers, e.csrf)
}

func (e *testEnv) doWith(client *http.Client, method, path string, body any, headers map[string]string, csrf string) (int, map[string]any) {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.baseURL+path, rdr)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		req.Header.Set("Origin", e.origin)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			e.t.Fatalf("%s %s: non-JSON response (%d): %s", method, path, resp.StatusCode, string(raw))
		}
	}
	return resp.StatusCode, out
}

func (e *testEnv) doRaw(method, path string, body any, headers map[string]string) (int, []byte) {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.baseURL+path, rdr)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		req.Header.Set("Origin", e.origin)
		if e.csrf != "" {
			req.Header.Set("X-CSRF-Token", e.csrf)
		}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func (e *testEnv) etag() string {
	e.t.Helper()
	status, body := e.do(http.MethodGet, "/api/v1/policy/version", nil, nil)
	if status != http.StatusOK {
		e.t.Fatalf("policy version status=%d body=%v", status, body)
	}
	s, _ := body["etag"].(string)
	return s
}

func (e *testEnv) preview(payload map[string]any) (int, map[string]any) {
	return e.do(http.MethodPost, "/api/v1/changes/preview", payload, map[string]string{"If-Match": e.etag()})
}

func (e *testEnv) apply(previewID, confirm, idemKey string) (int, map[string]any) {
	if idemKey == "" {
		idemKey = "idem-" + time.Now().Format("150405.000000000")
	}
	body := map[string]any{"previewId": previewID}
	if confirm != "" {
		body["confirm"] = confirm
	}
	return e.do(http.MethodPost, "/api/v1/changes/apply", body, map[string]string{
		"If-Match": e.etag(), "Idempotency-Key": idemKey,
	})
}

func (e *testEnv) reauth(password string) {
	e.t.Helper()
	status, body := e.do(http.MethodPost, "/api/v1/auth/reauth", map[string]any{"password": password}, nil)
	if status != http.StatusOK {
		e.t.Fatalf("reauth failed: %d %v", status, body)
	}
}

func (e *testEnv) previewApply(payload map[string]any, confirm string) (int, map[string]any) {
	e.t.Helper()
	if payload["reason"] == nil {
		payload["reason"] = "test change"
	}
	status, pv := e.preview(payload)
	if status != http.StatusOK {
		return status, pv
	}
	pid, _ := pv["previewId"].(string)
	return e.apply(pid, confirm, "")
}

func fpOf(pemBytes []byte) string {
	block, _ := pem.Decode(pemBytes)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	return FingerprintCert(leaf.Raw)
}

var _ = hex.EncodeToString
