package device

import (
	"bytes"
	"crypto/tls"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"yeebox/server/internal/config"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/testutil"
)

type fakeProvider struct{ cfg *config.Config }

func (f *fakeProvider) CurrentConfig() *config.Config { return f.cfg }

type fakeHooks struct {
	closed chan string
}

func newFakeHooks() *fakeHooks { return &fakeHooks{closed: make(chan string, 4)} }

func (h *fakeHooks) HandleRuleSync(c *Control, req *protocol.RuleSync, rawBody []byte, reqID uint32) {
}
func (h *fakeHooks) HandleBind(b *protocol.Bind, conn *tls.Conn)        {}
func (h *fakeHooks) HandleOpenError(c *Control, sessionID, code string) {}
func (h *fakeHooks) HandleCancel(c *Control, sessionID, code string)    {}
func (h *fakeHooks) HandleControlClosed(c *Control)                     { h.closed <- c.ControlID() }
func (h *fakeHooks) OnControlPaused(c *Control)                         {}
func (h *fakeHooks) Stats(c *Control) StatsSnapshot                     { return StatsSnapshot{} }

func testTLSServerConn(t *testing.T) *tls.Conn {
	t.Helper()
	certRes, err := testutil.WriteSelfSignedCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certRes.CertPEM, certRes.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type res struct {
		c   *tls.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			ch <- res{err: err}
			return
		}
		sc := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		ch <- res{c: sc, err: sc.Handshake()}
	}()
	rawC, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cc := tls.Client(rawC, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err := cc.Handshake(); err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { _ = r.c.Close(); _ = cc.Close() })
	return r.c
}

func TestControlQueueReservedSlotsAndStatsCoalescing(t *testing.T) {
	hooks := newFakeHooks()
	m := NewManager(&fakeProvider{cfg: &config.Config{}}, hooks, Options{Logger: slog.New(slog.DiscardHandler)})
	srv := testTLSServerConn(t)
	ctrl := &Control{
		mgr: m, deviceID: "box-01", controlID: strings.Repeat("a", 32), conn: srv,
		createdAt: time.Now(), stopCh: make(chan struct{}), wakeCh: make(chan struct{}, 1),
	}
	ctrl.lastPing = time.Now()
	m.registryMu.Lock()
	m.controls["box-01"] = ctrl
	m.registryMu.Unlock()

	openMsg := func(i int) *protocol.Open {
		return &protocol.Open{
			ControlID: ctrl.controlID, RuleID: "r1", Gen: 1,
			SessionID: strings.Repeat("b", 32), Ticket: strings.Repeat("A", 43),
			PeerIP: "127.0.0.1", PeerPort: 1000 + i,
		}
	}
	// 24 normal frames fit.
	for i := 0; i < NormalQueueLimit; i++ {
		if !ctrl.EnqueueOpen(openMsg(i)) {
			t.Fatalf("normal enqueue %d rejected below limit", i)
		}
	}
	// 25th normal frame rejected; reservation slots remain untouched.
	if ctrl.EnqueueOpen(openMsg(99)) {
		t.Fatal("normal OPEN accepted beyond reserved normal limit")
	}
	if !ctrl.Active() {
		t.Fatal("normal queue full must not close control")
	}
	// STATS is droppable/coalesced and never disconnects; dropped when busy.
	if ctrl.EnqueueStats(&protocol.Stats{ControlID: ctrl.controlID, Seq: 1}) {
		t.Fatal("STATS accepted while normal queue full")
	}
	if !ctrl.Active() {
		t.Fatal("dropped STATS closed the control")
	}
	// 8 reserved critical slots are available even with the normal queue full.
	for i := 0; i < ReservedCriticalSlots; i++ {
		if !ctrl.EnqueueCancel(strings.Repeat("c", 32), "IDLE_TIMEOUT") {
			t.Fatalf("critical enqueue %d rejected inside reserved slots", i)
		}
	}
	if ctrl.EnqueueCancel(strings.Repeat("c", 32), "IDLE_TIMEOUT") {
		t.Fatal("critical enqueue accepted past total queue size")
	}
	// Critical enqueue failure disconnects the generation.
	select {
	case id := <-hooks.closed:
		if id != ctrl.controlID {
			t.Fatalf("closed controlId = %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("control was not shut down after critical enqueue failure")
	}
	deadline := time.Now().Add(2 * time.Second)
	for ctrl.Active() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if ctrl.Active() {
		t.Fatal("control still active after queue-full shutdown")
	}
}

func decodeQueuedFrame(t *testing.T, f queuedFrame) protocol.Message {
	t.Helper()
	msg, err := protocol.ReadFrame(bytes.NewReader(f.data), protocol.ControlServer)
	if err != nil {
		t.Fatalf("decode queued frame: %v", err)
	}
	return msg
}

func TestControlStatsCoalesceAndFIFO(t *testing.T) {
	hooks := newFakeHooks()
	m := NewManager(&fakeProvider{cfg: &config.Config{}}, hooks, Options{Logger: slog.New(slog.DiscardHandler)})
	srv := testTLSServerConn(t)
	ctrl := &Control{
		mgr: m, deviceID: "box-01", controlID: strings.Repeat("d", 32), conn: srv,
		createdAt: time.Now(), stopCh: make(chan struct{}), wakeCh: make(chan struct{}, 1),
	}
	// Enqueue a normal OPEN, then STATS twice -> coalesced in place, order preserved.
	if !ctrl.EnqueueOpen(&protocol.Open{ControlID: ctrl.controlID, RuleID: "r1", Gen: 1, SessionID: strings.Repeat("e", 32), Ticket: strings.Repeat("A", 43), PeerIP: "127.0.0.1", PeerPort: 2001}) {
		t.Fatal("open enqueue failed")
	}
	if !ctrl.EnqueueStats(&protocol.Stats{ControlID: ctrl.controlID, Seq: 1}) {
		t.Fatal("stats enqueue failed")
	}
	if !ctrl.EnqueueStats(&protocol.Stats{ControlID: ctrl.controlID, Seq: 2, Active: 3}) {
		t.Fatal("stats coalesce failed")
	}
	if len(ctrl.queue) != 2 {
		t.Fatalf("queue length = %d after coalesce, want 2", len(ctrl.queue))
	}
	f1, ok := ctrl.popFrame()
	if !ok {
		t.Fatal("pop 1 failed")
	}
	if _, ok := decodeQueuedFrame(t, f1).(*protocol.Open); !ok {
		t.Fatalf("first frame is not OPEN")
	}
	f2, ok := ctrl.popFrame()
	if !ok {
		t.Fatal("pop 2 failed")
	}
	st, ok := decodeQueuedFrame(t, f2).(*protocol.Stats)
	if !ok || st.Seq != 2 || st.Active != 3 {
		t.Fatalf("coalesced stats frame = %#v", decodeQueuedFrame(t, f2))
	}
	if _, ok := ctrl.popFrame(); ok {
		t.Fatal("queue not empty")
	}
	// PONG and RULE_RESULT are critical; normal limit does not block them.
	for i := 0; i < NormalQueueLimit; i++ {
		ctrl.EnqueueStats(&protocol.Stats{ControlID: ctrl.controlID, Seq: uint32(i + 1)})
	}
	// All stats coalesced into one slot, so queue is not full yet; fill with OPENs.
	for i := len(ctrl.queue); i < NormalQueueLimit; i++ {
		ctrl.EnqueueOpen(&protocol.Open{ControlID: ctrl.controlID, RuleID: "r1", Gen: 1, SessionID: strings.Repeat("e", 32), Ticket: strings.Repeat("A", 43), PeerIP: "127.0.0.1", PeerPort: 3000 + i})
	}
	if ctrl.EnqueueOpen(&protocol.Open{ControlID: ctrl.controlID, RuleID: "r1", Gen: 1, SessionID: strings.Repeat("e", 32), Ticket: strings.Repeat("A", 43), PeerIP: "127.0.0.1", PeerPort: 3999}) {
		t.Fatal("normal OPEN accepted when normal queue full")
	}
	if !ctrl.enqueuePong(7) {
		t.Fatal("PONG rejected despite reserved slots")
	}
	if !ctrl.EnqueueRuleResult(1, 1, nil) {
		t.Fatal("RULE_RESULT rejected despite reserved slots")
	}
	if !ctrl.EnqueueRuleDown("r1", 1, "LISTENER_FAILED") {
		t.Fatal("RULE_DOWN rejected despite reserved slots")
	}
	// 5 more critical frames fill the remaining reserved slots (32 total = 24 + 8).
	for i := 0; i < 5; i++ {
		if !ctrl.EnqueueCancel(strings.Repeat("c", 32), "IDLE_TIMEOUT") {
			t.Fatalf("critical slot %d rejected", i)
		}
	}
	if ctrl.EnqueueCancel(strings.Repeat("c", 32), "IDLE_TIMEOUT") {
		t.Fatal("critical accepted beyond 32 total")
	}
	select {
	case <-hooks.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected shutdown after critical queue overflow")
	}
}

func TestNegotiateLimits(t *testing.T) {
	cfg := &config.Config{
		MaxSessions: 64, MaxPending: 16, MaxQueued: 32, QueueTimeoutMs: 1500,
	}
	dev := &config.Device{
		MaxRules: 10, MaxSessions: 4, MaxPending: 2, MaxQueued: 4, BandwidthKbps: 4096,
		PortRanges: [][2]int{{18080, 18089}}, SourceCidrs: []string{"203.0.113.8/32"},
	}
	// Device is the limiting layer for sessions (min with node 64 and client 8), but
	// client maxRules 5 and maxPending 1 are smaller than device values.
	l := NegotiateLimits(cfg, dev, protocol.Capacity{MaxRules: 5, MaxSessions: 8, MaxPending: 1})
	if l.MaxRules != 5 || l.MaxSessions != 4 || l.MaxPending != 1 || l.MaxQueued != 4 {
		t.Fatalf("limits = %+v", l)
	}
	if l.BandwidthKbps != 4096 || l.QueueTimeoutMs != 1500 || len(l.PortRanges) != 1 || l.PortRanges[0] != [2]int{18080, 18089} {
		t.Fatalf("limits passthrough = %+v", l)
	}
	// Node is the limiting layer.
	cfg2 := &config.Config{MaxSessions: 2, MaxPending: 1, MaxQueued: 50, QueueTimeoutMs: 0}
	l = NegotiateLimits(cfg2, dev, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 4})
	if l.MaxSessions != 2 || l.MaxPending != 1 || l.MaxRules != 10 || l.MaxQueued != 2 {
		t.Fatalf("node-limited limits = %+v", l)
	}
	if l.QueueTimeoutMs != 0 {
		t.Fatalf("queueTimeoutMs = %d", l.QueueTimeoutMs)
	}
	// Client capacity smaller than everything; maxPending never exceeds maxSessions.
	cfg3 := &config.Config{MaxSessions: 64, MaxPending: 16, MaxQueued: 32, QueueTimeoutMs: 500}
	l = NegotiateLimits(cfg3, dev, protocol.Capacity{MaxRules: 1, MaxSessions: 2, MaxPending: 3})
	if l.MaxSessions != 2 || l.MaxPending != 2 || l.MaxRules != 1 {
		t.Fatalf("client-limited limits = %+v", l)
	}
	if l.MaxPending > l.MaxSessions {
		t.Fatalf("maxPending %d > maxSessions %d", l.MaxPending, l.MaxSessions)
	}
	// Client capacity maxRules smaller than device.
	l = NegotiateLimits(cfg3, dev, protocol.Capacity{MaxRules: 3, MaxSessions: 4, MaxPending: 2})
	if l.MaxRules != 3 || l.MaxSessions != 4 || l.MaxPending != 2 {
		t.Fatalf("client-limited rules = %+v", l)
	}
}

func TestSameDevicePolicyAndReconcile(t *testing.T) {
	base := &config.Device{
		ID: "box-01", Enabled: true, TokenHashes: []string{strings.Repeat("a", 64)},
		PortRanges: [][2]int{{18080, 18089}}, SourceCidrs: []string{"203.0.113.8/32"},
		MaxRules: 10, MaxSessions: 4, MaxPending: 2, MaxQueued: 4, BandwidthKbps: 4096,
	}
	same := *base
	if !sameDevicePolicy(base, &same) {
		t.Fatal("identical policy reported different")
	}
	clone := func() *config.Device {
		c := *base
		c.PortRanges = append([][2]int(nil), base.PortRanges...)
		c.SourceCidrs = append([]string(nil), base.SourceCidrs...)
		c.TokenHashes = append([]string(nil), base.TokenHashes...)
		return &c
	}
	mutations := []struct {
		name string
		fn   func(d *config.Device)
	}{
		{"portRanges", func(d *config.Device) { d.PortRanges = [][2]int{{18080, 18088}} }},
		{"sourceCidrs", func(d *config.Device) { d.SourceCidrs = []string{"203.0.113.9/32"} }},
		{"maxRules", func(d *config.Device) { d.MaxRules = 9 }},
		{"maxSessions", func(d *config.Device) { d.MaxSessions = 3 }},
		{"maxPending", func(d *config.Device) { d.MaxPending = 1 }},
		{"maxQueued", func(d *config.Device) { d.MaxQueued = 3 }},
		{"bandwidthKbps", func(d *config.Device) { d.BandwidthKbps = 0 }},
	}
	for _, mut := range mutations {
		d := clone()
		mut.fn(d)
		if sameDevicePolicy(base, d) {
			t.Errorf("policy change %s not detected", mut.name)
		}
	}
	// Token hash list changes alone are not a policy change.
	d := clone()
	d.TokenHashes = []string{strings.Repeat("a", 64), strings.Repeat("b", 64)}
	if !sameDevicePolicy(base, d) {
		t.Error("token hash list change flagged as policy change")
	}
}
