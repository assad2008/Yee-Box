package app

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"yeebox/server/internal/auth"
	"yeebox/server/internal/config"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/testutil"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type cfgSpec struct {
	DeviceID        string
	Enabled         *bool
	TokenHashes     []string
	PortRanges      [][2]int
	SourceCidrs     []string
	MaxRules        int
	MaxSessions     int
	MaxPending      int
	MaxQueued       int
	BandwidthKbps   int
	NodeMaxSessions int
	NodeMaxPending  int
	NodeMaxQueued   int
	QueueTimeoutMs  int
	Listen          string
	PublicBind      string
	CertFile        string
	KeyFile         string
	ReservedPorts   []int
	ExtraDevice     map[string]any
}

func defaultSpec() cfgSpec {
	return cfgSpec{
		DeviceID:        "box-01",
		SourceCidrs:     []string{"127.0.0.0/8"},
		MaxRules:        4,
		MaxSessions:     4,
		MaxPending:      2,
		MaxQueued:       2,
		BandwidthKbps:   0,
		NodeMaxSessions: 8,
		NodeMaxPending:  4,
		NodeMaxQueued:   4,
		QueueTimeoutMs:  500,
		Listen:          "127.0.0.1:7443",
		PublicBind:      "127.0.0.1",
		ReservedPorts:   []int{22, 80, 443, 7443},
	}
}

func (s cfgSpec) toMap(cert *testutil.CertResult, tokenHashes []string) map[string]any {
	if s.DeviceID == "" {
		s.DeviceID = "box-01"
	}
	if s.Listen == "" {
		s.Listen = "127.0.0.1:7443"
	}
	if s.PublicBind == "" {
		s.PublicBind = "127.0.0.1"
	}
	if s.SourceCidrs == nil {
		s.SourceCidrs = []string{"127.0.0.0/8"}
	}
	if s.ReservedPorts == nil {
		s.ReservedPorts = []int{22, 80, 443, 7443}
	}
	if len(tokenHashes) == 0 {
		tokenHashes = []string{strings.Repeat("a", 64)}
	}
	enabled := true
	if s.Enabled != nil {
		enabled = *s.Enabled
	}
	pr := make([]any, 0, len(s.PortRanges))
	for _, r := range s.PortRanges {
		pr = append(pr, []any{r[0], r[1]})
	}
	sc := make([]any, 0, len(s.SourceCidrs))
	for _, c := range s.SourceCidrs {
		sc = append(sc, c)
	}
	th := make([]any, 0, len(tokenHashes))
	for _, h := range tokenHashes {
		th = append(th, h)
	}
	rp := make([]any, 0, len(s.ReservedPorts))
	for _, p := range s.ReservedPorts {
		rp = append(rp, p)
	}
	dev := map[string]any{
		"id":            s.DeviceID,
		"enabled":       enabled,
		"tokenHashes":   th,
		"portRanges":    pr,
		"sourceCidrs":   sc,
		"maxRules":      s.MaxRules,
		"maxSessions":   s.MaxSessions,
		"maxPending":    s.MaxPending,
		"maxQueued":     s.MaxQueued,
		"bandwidthKbps": s.BandwidthKbps,
	}
	for k, v := range s.ExtraDevice {
		dev[k] = v
	}
	return map[string]any{
		"listen":         s.Listen,
		"publicBind":     s.PublicBind,
		"certFile":       cert.CertFile,
		"keyFile":        cert.KeyFile,
		"reservedPorts":  rp,
		"maxSessions":    s.NodeMaxSessions,
		"maxPending":     s.NodeMaxPending,
		"maxQueued":      s.NodeMaxQueued,
		"queueTimeoutMs": s.QueueTimeoutMs,
		"devices":        []any{dev},
	}
}

func writeJSONConfig(t *testing.T, path string, m map[string]any) {
	t.Helper()
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func defaultTestOptions() Options {
	return Options{
		ListenAddr:          "127.0.0.1:0",
		HandshakeTimeout:    2 * time.Second,
		FirstFrameTimeout:   time.Second,
		AuthErrorTimeout:    500 * time.Millisecond,
		ControlWriteTimeout: 500 * time.Millisecond,
		PauseAfter:          30 * time.Second,
		DeadAfter:           45 * time.Second,
		StatsInterval:       100 * time.Millisecond,
		WatchdogInterval:    10 * time.Millisecond,
		PairTimeout:         2 * time.Second,
		BindReadyTimeout:    500 * time.Millisecond,
		RelayWriteTimeout:   time.Second,
		RelayDrainTimeout:   300 * time.Millisecond,
		DrainTimeout:        2 * time.Second,
		DrainPoll:           5 * time.Millisecond,
		Now:                 time.Now,
	}
}

type testEnv struct {
	t         *testing.T
	dir       string
	cfgPath   string
	cert      *testutil.CertResult
	spec      cfgSpec
	hashes    []string
	token     string
	tokenHash string
	app       *App
	logBuf    *lockedBuffer
}

func newTestEnv(t *testing.T, spec cfgSpec, mut func(*Options)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	cert, err := testutil.WriteSelfSignedCert(dir)
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	token, hash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	e := &testEnv{t: t, dir: dir, cert: cert, spec: spec, token: token, tokenHash: hash}
	e.hashes = spec.TokenHashes
	if len(e.hashes) == 0 {
		e.hashes = []string{hash}
	}
	e.cfgPath = filepath.Join(dir, "config.json")
	e.writeSpec(spec, e.hashes)
	e.start(mut)
	t.Cleanup(func() { e.app.Shutdown() })
	return e
}

func (e *testEnv) writeSpec(spec cfgSpec, hashes []string) {
	e.t.Helper()
	writeJSONConfig(e.t, e.cfgPath, spec.toMap(e.cert, hashes))
}

func (e *testEnv) start(mut func(*Options)) {
	e.t.Helper()
	opts := defaultTestOptions()
	if mut != nil {
		mut(&opts)
	}
	lb := &lockedBuffer{}
	opts.Logger = slog.New(slog.NewTextHandler(lb, &slog.HandlerOptions{Level: slog.LevelInfo}))
	e.logBuf = lb
	cfg, err := config.Load(e.cfgPath)
	if err != nil {
		e.t.Fatalf("load config: %v", err)
	}
	a, err := New(cfg, opts)
	if err != nil {
		e.t.Fatalf("app.New: %v", err)
	}
	if err := a.Start(); err != nil {
		e.t.Fatalf("app.Start: %v", err)
	}
	e.app = a
}

func (e *testEnv) accessAddr() string { return e.app.Addr().String() }

func freePort(t *testing.T) int {
	t.Helper()
	p, err := testutil.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func freePorts(t *testing.T, n int) []int {
	t.Helper()
	seen := map[int]bool{}
	var out []int
	for len(out) < n {
		p := freePort(t)
		if seen[p] || p == 7443 {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func singlePortRanges(ports []int) [][2]int {
	out := make([][2]int, len(ports))
	for i, p := range ports {
		out[i] = [2]int{p, p}
	}
	return out
}

// ---- mock device ----

var errMockTimeout = errors.New("mock timeout")

type mockDevice struct {
	t       *testing.T
	env     *testEnv
	conn    *tls.Conn
	nextReq uint32
	mu      sync.Mutex
	stats   []*protocol.Stats
	pending []protocol.Message
}

func (e *testEnv) dialTLS() (*tls.Conn, error) {
	d := &net.Dialer{Timeout: 2 * time.Second}
	return tls.DialWithDialer(d, "tcp4", e.accessAddr(), &tls.Config{
		InsecureSkipVerify: true, // test-only self-signed loopback certificate
		MinVersion:         tls.VersionTLS12,
	})
}

func (e *testEnv) newMockDevice() *mockDevice {
	e.t.Helper()
	conn, err := e.dialTLS()
	if err != nil {
		e.t.Fatalf("dial access: %v", err)
	}
	d := &mockDevice{t: e.t, env: e, conn: conn}
	e.t.Cleanup(func() { _ = conn.Close() })
	return d
}

func (d *mockDevice) reqID() uint32 {
	d.nextReq++
	if d.nextReq == 0 {
		d.nextReq = 1
	}
	return d.nextReq
}

func (d *mockDevice) write(msg protocol.Message) error {
	_ = d.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	err := protocol.WriteFrame(d.conn, msg)
	_ = d.conn.SetWriteDeadline(time.Time{})
	return err
}

func (d *mockDevice) writeRaw(tp protocol.Type, reqID uint32, body []byte) error {
	hdr, err := protocol.EncodeHeader(tp, reqID, len(body))
	if err != nil {
		return err
	}
	frame := append(hdr[:], body...)
	_ = d.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	err = protocol.WriteAll(d.conn, frame)
	_ = d.conn.SetWriteDeadline(time.Time{})
	return err
}

func (d *mockDevice) record(st *protocol.Stats) {
	d.mu.Lock()
	d.stats = append(d.stats, st)
	d.mu.Unlock()
}

func (d *mockDevice) pushPending(msg protocol.Message) {
	d.mu.Lock()
	d.pending = append(d.pending, msg)
	d.mu.Unlock()
}

func (d *mockDevice) popPending() protocol.Message {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.pending) == 0 {
		return nil
	}
	m := d.pending[0]
	d.pending = d.pending[1:]
	return m
}

// nextEvent returns the next non-STATS control frame, recording STATS frames
// as they arrive. It returns errMockTimeout after timeout.
func (d *mockDevice) nextEvent(timeout time.Duration) (protocol.Message, error) {
	if m := d.popPending(); m != nil {
		return m, nil
	}
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, errMockTimeout
		}
		_ = d.conn.SetReadDeadline(time.Now().Add(rem))
		msg, err := protocol.ReadFrame(d.conn, protocol.ControlServer)
		_ = d.conn.SetReadDeadline(time.Time{})
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, errMockTimeout
			}
			return nil, err
		}
		if st, ok := msg.(*protocol.Stats); ok {
			d.record(st)
			continue
		}
		return msg, nil
	}
}

func (d *mockDevice) waitForStats(cond func(*protocol.Stats) bool, timeout time.Duration) *protocol.Stats {
	d.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		d.mu.Lock()
		for _, st := range d.stats {
			if cond(st) {
				d.mu.Unlock()
				return st
			}
		}
		d.mu.Unlock()
		rem := time.Until(deadline)
		if rem <= 0 {
			d.t.Fatalf("timed out waiting for matching STATS")
		}
		_ = d.conn.SetReadDeadline(time.Now().Add(rem))
		msg, err := protocol.ReadFrame(d.conn, protocol.ControlServer)
		_ = d.conn.SetReadDeadline(time.Time{})
		if err != nil {
			d.t.Fatalf("control read while waiting for STATS: %v", err)
		}
		if st, ok := msg.(*protocol.Stats); ok {
			d.record(st)
		} else {
			d.pushPending(msg)
		}
	}
}

func (d *mockDevice) lastStats() *protocol.Stats {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.stats) == 0 {
		return nil
	}
	return d.stats[len(d.stats)-1]
}

// authenticate sends AUTH and returns the response (AUTH_OK or ERROR).
func (d *mockDevice) authenticate(deviceID, token string, cap protocol.Capacity) protocol.Message {
	d.t.Helper()
	req := d.reqID()
	if err := d.write(&protocol.Auth{ReqID: req, DeviceID: deviceID, DeviceToken: token, Firmware: "2.0.0", Capacity: cap}); err != nil {
		d.t.Fatalf("write AUTH: %v", err)
	}
	msg, err := d.nextEvent(2 * time.Second)
	if err != nil {
		d.t.Fatalf("read AUTH response: %v", err)
	}
	switch m := msg.(type) {
	case *protocol.AuthOK:
		if m.ReqID != req {
			d.t.Fatalf("AUTH_OK requestId %d, want %d", m.ReqID, req)
		}
	case *protocol.ErrorMsg:
		if m.ReqID != req {
			d.t.Fatalf("ERROR requestId %d, want %d", m.ReqID, req)
		}
	}
	return msg
}

// authOK authenticates and requires AUTH_OK.
func (d *mockDevice) authOK(deviceID, token string, cap protocol.Capacity) *protocol.AuthOK {
	d.t.Helper()
	msg := d.authenticate(deviceID, token, cap)
	ok, is := msg.(*protocol.AuthOK)
	if !is {
		d.t.Fatalf("expected AUTH_OK, got %#v", msg)
	}
	return ok
}

func (d *mockDevice) ping() {
	d.t.Helper()
	req := d.reqID()
	if err := d.write(&protocol.Ping{ReqID: req}); err != nil {
		d.t.Fatalf("write PING: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		msg, err := d.nextEvent(time.Until(deadline))
		if err != nil {
			d.t.Fatalf("wait PONG: %v", err)
		}
		pong, ok := msg.(*protocol.Pong)
		if !ok {
			d.t.Fatalf("expected PONG, got %#v", msg)
		}
		if pong.ReqID != req {
			d.t.Fatalf("PONG requestId %d, want %d", pong.ReqID, req)
		}
		return
	}
}

func (d *mockDevice) ruleSync(rev uint32, rules []protocol.Rule) protocol.Message {
	d.t.Helper()
	req := d.reqID()
	if err := d.write(&protocol.RuleSync{ReqID: req, Rev: rev, Rules: rules}); err != nil {
		d.t.Fatalf("write RULE_SYNC: %v", err)
	}
	msg, err := d.nextEvent(3 * time.Second)
	if err != nil {
		d.t.Fatalf("read RULE_SYNC response: %v", err)
	}
	switch m := msg.(type) {
	case *protocol.RuleResult:
		if m.ReqID != req {
			d.t.Fatalf("RULE_RESULT requestId %d, want %d", m.ReqID, req)
		}
	case *protocol.ErrorMsg:
		if m.ReqID != req {
			d.t.Fatalf("ERROR requestId %d, want %d", m.ReqID, req)
		}
	}
	return msg
}

func (d *mockDevice) mustRuleSync(rev uint32, rules []protocol.Rule) *protocol.RuleResult {
	d.t.Helper()
	msg := d.ruleSync(rev, rules)
	res, ok := msg.(*protocol.RuleResult)
	if !ok {
		d.t.Fatalf("expected RULE_RESULT, got %#v", msg)
	}
	return res
}

// expectClosedAfterError asserts the next event is ERROR with code, then that
// the server closes the connection.
func (d *mockDevice) expectClosedAfterError(code string) {
	d.t.Helper()
	msg, err := d.nextEvent(2 * time.Second)
	if err != nil {
		d.t.Fatalf("expected ERROR %s, got read error %v", code, err)
	}
	em, ok := msg.(*protocol.ErrorMsg)
	if !ok {
		d.t.Fatalf("expected ERROR %s, got %#v", code, msg)
	}
	if em.Code != code || em.Retryable {
		d.t.Fatalf("ERROR code=%s retryable=%v, want %s retryable=false", em.Code, em.Retryable, code)
	}
	// Connection must then be closed.
	_ = d.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		_, err := protocol.ReadFrame(d.conn, protocol.ControlServer)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				d.t.Fatalf("connection not closed after ERROR %s", code)
			}
			return // reset/closed
		}
	}
}

func (d *mockDevice) close() { _ = d.conn.Close() }

// standardRule builds a RULE_SYNC rule entry.
func standardRule(id string, gen uint32, port int, allowed []string, maxSessions int) protocol.Rule {
	if allowed == nil {
		allowed = []string{"127.0.0.0/8"}
	}
	if maxSessions == 0 {
		maxSessions = 2
	}
	return protocol.Rule{
		ID: id, Gen: gen, RemotePort: port, AllowedSources: allowed,
		MaxSessions: maxSessions, IdleTimeoutSec: 60, BandwidthKbps: 0,
	}
}

func resultByID(t *testing.T, res *protocol.RuleResult, id string) protocol.RuleResultItem {
	t.Helper()
	for _, r := range res.Results {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("result for rule %q not found in %+v", id, res.Results)
	return protocol.RuleResultItem{}
}

func dialPublic(t *testing.T, port int) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatalf("dial public port %d: %v", port, err)
	}
	return c.(*net.TCPConn)
}

func expectPublicClosed(t *testing.T, c *net.TCPConn, timeout time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 16)
	n, err := c.Read(buf)
	if err == nil {
		t.Fatalf("expected closed connection, read %d bytes", n)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("connection was not closed within %v", timeout)
	}
}

// ---- data connection helpers ----

func (e *testEnv) dialData() *tls.Conn {
	e.t.Helper()
	conn, err := e.dialTLS()
	if err != nil {
		e.t.Fatalf("dial data TLS: %v", err)
	}
	e.t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func bindData(t *testing.T, conn *tls.Conn, b *protocol.Bind) (protocol.Message, error) {
	t.Helper()
	if b.ReqID == 0 {
		b.ReqID = 1
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err := protocol.WriteFrame(conn, b); err != nil {
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	msg, err := protocol.ReadFrame(conn, protocol.DataServer)
	_ = conn.SetReadDeadline(time.Time{})
	return msg, err
}

func bindForOpen(t *testing.T, env *testEnv, open *protocol.Open, reqID uint32) (*tls.Conn, *protocol.Ready) {
	t.Helper()
	conn := env.dialData()
	msg, err := bindData(t, conn, &protocol.Bind{
		ReqID: reqID, ControlID: open.ControlID, RuleID: open.RuleID, Gen: open.Gen,
		SessionID: open.SessionID, Ticket: open.Ticket,
	})
	if err != nil {
		t.Fatalf("bindData: %v", err)
	}
	ready, ok := msg.(*protocol.Ready)
	if !ok {
		t.Fatalf("expected READY, got %#v", msg)
	}
	if ready.SessionID != open.SessionID || ready.ReqID != reqID {
		t.Fatalf("READY mismatch: %+v", ready)
	}
	return conn, ready
}

func readOpen(t *testing.T, dev *mockDevice, timeout time.Duration) *protocol.Open {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		msg, err := dev.nextEvent(time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for OPEN: %v", err)
		}
		if open, ok := msg.(*protocol.Open); ok {
			return open
		}
		// Ignore CANCEL/RULE_DOWN if any; tests that expect them check directly.
	}
}

func expectNoControlEvent(t *testing.T, dev *mockDevice, d time.Duration) {
	t.Helper()
	msg, err := dev.nextEvent(d)
	if err == nil {
		t.Fatalf("expected no control event, got %#v", msg)
	}
	if !errors.Is(err, errMockTimeout) {
		t.Fatalf("unexpected read error: %v", err)
	}
}

func expectControlEventType(t *testing.T, dev *mockDevice, timeout time.Duration, check func(protocol.Message) bool, desc string) protocol.Message {
	t.Helper()
	msg, err := dev.nextEvent(timeout)
	if err != nil {
		t.Fatalf("waiting for %s: %v", desc, err)
	}
	if !check(msg) {
		t.Fatalf("expected %s, got %#v", desc, msg)
	}
	return msg
}

// ---- local echo TCP target ----

func startEchoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

// serveMockEchoSession emulates the ESP32 relay session: it connects to the
// local target, forwards DATA/FIN both ways and closes the data TLS cleanly
// after both directions finish. It reports a single result on done.
func serveMockEchoSession(t *testing.T, data *tls.Conn, targetAddr string, done chan<- error) {
	errCh := make(chan error, 2)
	target, err := net.DialTimeout("tcp4", targetAddr, 2*time.Second)
	if err != nil {
		// Fail the session cleanly.
		done <- err
		return
	}
	tgt := target.(*net.TCPConn)
	var wmu sync.Mutex
	send := func(msg protocol.Message) error {
		wmu.Lock()
		defer wmu.Unlock()
		_ = data.SetWriteDeadline(time.Now().Add(2 * time.Second))
		err := protocol.WriteFrame(data, msg)
		_ = data.SetWriteDeadline(time.Time{})
		return err
	}
	finished := func() {
		_ = target.Close()
		_ = data.Close()
	}
	// target -> data
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := target.Read(buf)
			if n > 0 {
				if werr := send(&protocol.Data{Payload: append([]byte(nil), buf[:n]...)}); werr != nil {
					errCh <- werr
					return
				}
			}
			if rerr == io.EOF {
				errCh <- send(&protocol.Fin{})
				return
			}
			if rerr != nil {
				errCh <- rerr
				return
			}
		}
	}()
	// data -> target
	go func() {
		for {
			msg, rerr := protocol.ReadFrame(data, protocol.DataDevice)
			if rerr != nil {
				errCh <- rerr
				return
			}
			switch m := msg.(type) {
			case *protocol.Data:
				if _, werr := target.Write(m.Payload); werr != nil {
					errCh <- werr
					return
				}
			case *protocol.Fin:
				if werr := tgt.CloseWrite(); werr != nil {
					errCh <- werr
					return
				}
				// The server sends nothing after FIN on this direction; this
				// goroutine is done. The target->data goroutine will send our
				// FIN when the target closes and then the session closes TLS.
				errCh <- nil
				return
			case *protocol.Rst:
				errCh <- fmt.Errorf("device received RST %s", m.Code)
				return
			default:
				errCh <- fmt.Errorf("unexpected frame %T", msg)
				return
			}
		}
	}()
	var firstErr error
	for i := 0; i < 2; i++ {
		select {
		case e := <-errCh:
			if e != nil && firstErr == nil {
				firstErr = e
				finished()
			}
		case <-time.After(10 * time.Second):
			if firstErr == nil {
				firstErr = errors.New("mock relay timeout")
			}
			finished()
			i = 2
		}
	}
	finished()
	done <- firstErr
}

// startEchoSessionForOpen spawns the mock device echo session for an OPEN and
// returns the data conn plus a done channel.
func startEchoSessionForOpen(t *testing.T, env *testEnv, open *protocol.Open, targetAddr string) (<-chan error, *tls.Conn) {
	t.Helper()
	dataConn := env.dialData()
	msg, err := bindData(t, dataConn, &protocol.Bind{
		ReqID: 1, ControlID: open.ControlID, RuleID: open.RuleID, Gen: open.Gen,
		SessionID: open.SessionID, Ticket: open.Ticket,
	})
	if err != nil {
		t.Fatalf("bindData: %v", err)
	}
	if _, ok := msg.(*protocol.Ready); !ok {
		t.Fatalf("expected READY, got %#v", msg)
	}
	done := make(chan error, 1)
	go serveMockEchoSession(t, dataConn, targetAddr, done)
	return done, dataConn
}

func payloadBytes(n int) []byte {
	b := make([]byte, n)
	var x uint32 = 0x12345678
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x >> 24)
	}
	// embed zero bytes
	for i := 0; i < n; i += 97 {
		b[i] = 0
	}
	return b
}
