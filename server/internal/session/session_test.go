package session

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"yeebox/server/internal/protocol"
)

type fakeControl struct {
	mu          sync.Mutex
	id          string
	limits      protocol.Limits
	opens       []*protocol.Open
	cancels     []*protocol.Cancel
	active      bool
	allowed     bool
	enqueueOK   bool
	enqueueFail bool
}

func newFakeControl(limits protocol.Limits) *fakeControl {
	return &fakeControl{id: "0123456789abcdef0123456789abcdef", limits: limits, active: true, allowed: true, enqueueOK: true}
}

func (f *fakeControl) ControlID() string { return f.id }
func (f *fakeControl) DeviceID() string  { return "box-01" }
func (f *fakeControl) Limits() protocol.Limits {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.limits
}
func (f *fakeControl) Active() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active
}
func (f *fakeControl) AdmissionAllowed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active && f.allowed
}
func (f *fakeControl) EnqueueOpen(o *protocol.Open) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.enqueueOK || f.enqueueFail {
		return false
	}
	cp := *o
	f.opens = append(f.opens, &cp)
	return true
}
func (f *fakeControl) EnqueueCancel(id, code string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancels = append(f.cancels, &protocol.Cancel{SessionID: id, Code: code})
	return true
}
func (f *fakeControl) takeOpens() []*protocol.Open {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.opens
	f.opens = nil
	return out
}
func (f *fakeControl) takeCancels() []*protocol.Cancel {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.cancels
	f.cancels = nil
	return out
}
func (f *fakeControl) openCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.opens)
}
func (f *fakeControl) cancelCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.cancels)
}

func tcpPair(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan *net.TCPConn, 1)
	errc := make(chan error, 1)
	go func() {
		c, err := ln.AcceptTCP()
		if err != nil {
			errc <- err
			return
		}
		ch <- c
	}()
	cli, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	var srv *net.TCPConn
	select {
	case srv = <-ch:
	case err := <-errc:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("accept timeout")
	}
	t.Cleanup(func() { cli.Close(); srv.Close() })
	return cli, srv
}

func baseLimits() protocol.Limits {
	return protocol.Limits{
		PortRanges:     [][2]int{{20000, 20010}},
		SourceCidrs:    []string{"127.0.0.0/8"},
		MaxRules:       4,
		MaxSessions:    4,
		MaxPending:     2,
		BandwidthKbps:  0,
		QueueTimeoutMs: 1500,
		MaxQueued:      4,
	}
}

func newTestManager(provider LimitsProvider, opts Options) *Manager {
	if opts.PairTimeout == 0 {
		opts.PairTimeout = 3 * time.Second
	}
	if opts.BindReadyTimeout == 0 {
		opts.BindReadyTimeout = 300 * time.Millisecond
	}
	return NewManager(provider, opts)
}

func registerRule(m *Manager, ctrl *fakeControl, id string, maxSessions int, allowed ...string) *Rule {
	if len(allowed) == 0 {
		allowed = []string{"127.0.0.0/8"}
	}
	prefixes := make([]netip.Prefix, 0, len(allowed))
	for _, s := range allowed {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	return m.RegisterRule(RuleParams{
		Control: ctrl, DeviceID: ctrl.DeviceID(), RuleID: id, Gen: 1, RemotePort: 20000,
		AllowedSources: prefixes, MaxSessions: maxSessions, IdleTimeoutSec: 60, BandwidthKbps: 0,
	})
}

func acceptPeer(t *testing.T, m *Manager, rule *Rule, port int) (client, server *net.TCPConn) {
	t.Helper()
	client, server = tcpPair(t)
	ap := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	m.HandleAccept(rule, server, ap, time.Now())
	return client, server
}

func TestRoundRobinQueueingFIFO(t *testing.T) {
	limits := baseLimits()
	limits.MaxSessions = 1
	limits.MaxPending = 1
	limits.MaxQueued = 4
	ctrl := newFakeControl(limits)
	node := NodeLimits{MaxSessions: 4, MaxPending: 4, MaxQueued: 8, QueueTimeoutMs: 2000}
	m := newTestManager(LimitsProviderFunc(func() NodeLimits { return node }), Options{})
	t.Cleanup(m.Stop)
	r1 := registerRule(m, ctrl, "r1", 1)
	r2 := registerRule(m, ctrl, "r2", 1)

	// First connection reserves the single device session immediately.
	c0, _ := acceptPeer(t, m, r1, 41001)
	opens := ctrl.takeOpens()
	if len(opens) != 1 || opens[0].PeerPort != 41001 || opens[0].RuleID != "r1" {
		t.Fatalf("initial OPEN = %+v", opens)
	}
	// Queue two entries per rule: r1 [41002,41003], r2 [41004,41005].
	acceptPeer(t, m, r1, 41002)
	acceptPeer(t, m, r2, 41004)
	acceptPeer(t, m, r1, 41003)
	acceptPeer(t, m, r2, 41005)
	if n := ctrl.openCount(); n != 0 {
		t.Fatalf("queued accepts produced %d OPENs", n)
	}
	st := m.StatsFor(ctrl.ControlID())
	if st.Queued != 4 || st.Pending != 1 || st.Active != 0 {
		t.Fatalf("stats with queue = %+v", st)
	}
	// Free capacity one at a time; round-robin across rules, FIFO within rule.
	wantOrder := []int{41002, 41004, 41003, 41005}
	prev := opens[0]
	for i, wantPort := range wantOrder {
		m.HandleOpenError(ctrl.ControlID(), prev.SessionID, "TEST")
		m.HandleOpenError(ctrl.ControlID(), prev.SessionID, "TEST") // idempotent duplicate must not double-release
		got := ctrl.takeOpens()
		if len(got) != 1 {
			t.Fatalf("step %d: expected 1 OPEN, got %d", i, len(got))
		}
		if got[0].PeerPort != wantPort {
			t.Fatalf("step %d: dequeued peerPort %d, want %d", i, got[0].PeerPort, wantPort)
		}
		prev = got[0]
	}
	st = m.StatsFor(ctrl.ControlID())
	if st.Queued != 0 || st.Pending != 1 || st.Active != 0 {
		t.Fatalf("stats after draining queue = %+v", st)
	}
	// The second HandleOpenError for each session was a duplicate and did not
	// corrupt counters. Free the last session and verify zeros.
	m.HandleOpenError(ctrl.ControlID(), prev.SessionID, "TEST")
	m.HandleOpenError(ctrl.ControlID(), prev.SessionID, "TEST")
	st = m.StatsFor(ctrl.ControlID())
	if st.Queued != 0 || st.Pending != 0 || st.Active != 0 {
		t.Fatalf("stats after final release = %+v", st)
	}
	// Duplicate / unknown CANCEL ignored.
	m.HandleCancelFromDevice(ctrl.ControlID(), prev.SessionID, "X")
	m.HandleCancelFromDevice("unknown-control", prev.SessionID, "X")
	_ = c0
}

func TestQueueFullQuotaAndTimeout(t *testing.T) {
	// Queue full / disabled behaviour.
	limits := baseLimits()
	limits.MaxSessions = 1
	limits.MaxPending = 1
	limits.MaxQueued = 1
	ctrl := newFakeControl(limits)
	node := NodeLimits{MaxSessions: 4, MaxPending: 4, MaxQueued: 1, QueueTimeoutMs: 2000}
	m := newTestManager(LimitsProviderFunc(func() NodeLimits { return node }), Options{})
	t.Cleanup(m.Stop)
	r := registerRule(m, ctrl, "r1", 1, "127.0.0.0/8")
	c1, _ := acceptPeer(t, m, r, 42001)
	_ = c1
	opens := ctrl.takeOpens()
	if len(opens) != 1 {
		t.Fatalf("expected 1 OPEN, got %d", len(opens))
	}
	// Second goes to the single device queue slot.
	c2, _ := acceptPeer(t, m, r, 42002)
	_ = c2
	// Third exceeds queue capacity -> rejected immediately, quotaDrops++.
	c3, _ := acceptPeer(t, m, r, 42003)
	expectClosed(t, c3)
	st := m.StatsFor(ctrl.ControlID())
	if st.Queued != 1 || st.Counters.QuotaDrops != 1 || st.Pending != 1 {
		t.Fatalf("stats after queue full = %+v", st)
	}
	// Free the active reservation -> queued c2 dispatched.
	m.HandleOpenError(ctrl.ControlID(), opens[0].SessionID, "TEST")
	opens2 := ctrl.takeOpens()
	if len(opens2) != 1 || opens2[0].PeerPort != 42002 {
		t.Fatalf("expected queued OPEN for 42002, got %+v", opens2)
	}
	m.HandleOpenError(ctrl.ControlID(), opens2[0].SessionID, "TEST")

	// Queue timeout: short queueTimeoutMs in node limits.
	node2 := NodeLimits{MaxSessions: 4, MaxPending: 4, MaxQueued: 1, QueueTimeoutMs: 60}
	m2 := newTestManager(LimitsProviderFunc(func() NodeLimits { return node2 }), Options{})
	t.Cleanup(m2.Stop)
	ctrl2 := newFakeControl(limits)
	r2 := registerRule(m2, ctrl2, "r1", 1)
	cA, _ := acceptPeer(t, m2, r2, 42101)
	_ = cA
	openA := ctrl2.takeOpens()
	if len(openA) != 1 {
		t.Fatalf("expected OPEN for first accept")
	}
	cB, _ := acceptPeer(t, m2, r2, 42102)
	expectClosedWithin(t, cB, time.Second)
	// Wait for timeout accounting.
	deadline := time.Now().Add(time.Second)
	for {
		st := m2.StatsFor(ctrl2.ControlID())
		if st.Counters.QueueTimeouts == 1 && st.Queued == 0 && st.Counters.QuotaDrops == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("queue timeout stats = %+v", st)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if ctrl2.openCount() != 0 {
		t.Fatal("timed-out queued connection produced an OPEN")
	}
	// Timed-out entry is gone: freeing capacity does not produce an OPEN.
	m2.HandleOpenError(ctrl2.ControlID(), openA[0].SessionID, "TEST")
	if ctrl2.openCount() != 0 {
		t.Fatal("timed-out entry was dispatched after capacity freed")
	}
}

func TestQueueDisabledRejectsWithQuotaDrop(t *testing.T) {
	limits := baseLimits()
	limits.MaxSessions = 1
	limits.MaxPending = 1
	limits.MaxQueued = 0 // queue disabled at device layer
	ctrl := newFakeControl(limits)
	node := NodeLimits{MaxSessions: 4, MaxPending: 4, MaxQueued: 4, QueueTimeoutMs: 2000}
	m := newTestManager(LimitsProviderFunc(func() NodeLimits { return node }), Options{})
	t.Cleanup(m.Stop)
	r := registerRule(m, ctrl, "r1", 1)
	c1, _ := acceptPeer(t, m, r, 43001)
	_ = c1
	opens := ctrl.takeOpens()
	if len(opens) != 1 {
		t.Fatalf("expected 1 OPEN")
	}
	c2, _ := acceptPeer(t, m, r, 43002)
	expectClosed(t, c2)
	st := m.StatsFor(ctrl.ControlID())
	if st.Counters.QuotaDrops != 1 || st.Queued != 0 || st.Counters.QueueTimeouts != 0 {
		t.Fatalf("stats after queue-disabled reject = %+v", st)
	}
	m.HandleOpenError(ctrl.ControlID(), opens[0].SessionID, "TEST")
	if ctrl.openCount() != 0 {
		t.Fatal("rejected connection was later dispatched")
	}
}

func TestACLDropAndNoOpen(t *testing.T) {
	limits := baseLimits()
	ctrl := newFakeControl(limits)
	node := NodeLimits{MaxSessions: 4, MaxPending: 4, MaxQueued: 4, QueueTimeoutMs: 2000}
	m := newTestManager(LimitsProviderFunc(func() NodeLimits { return node }), Options{})
	t.Cleanup(m.Stop)
	r := registerRule(m, ctrl, "r1", 2, "203.0.113.8/32")
	c2, srv := tcpPair(t)
	m.HandleAccept(r, srv, netip.MustParseAddrPort("127.0.0.1:44002"), time.Now())
	expectClosed(t, c2)
	if ctrl.openCount() != 0 {
		t.Fatal("ACL-dropped connection produced OPEN")
	}
	st := m.StatsFor(ctrl.ControlID())
	if st.Counters.ACLDrops != 1 || st.Pending != 0 || st.Queued != 0 {
		t.Fatalf("stats after ACL drop = %+v", st)
	}
}

func TestEnqueueOpenFailureReleasesReservation(t *testing.T) {
	limits := baseLimits()
	limits.MaxSessions = 1
	limits.MaxPending = 1
	ctrl := newFakeControl(limits)
	ctrl.enqueueFail = true
	node := NodeLimits{MaxSessions: 4, MaxPending: 4, MaxQueued: 4, QueueTimeoutMs: 2000}
	m := newTestManager(LimitsProviderFunc(func() NodeLimits { return node }), Options{})
	t.Cleanup(m.Stop)
	r := registerRule(m, ctrl, "r1", 1)
	c, _ := acceptPeer(t, m, r, 45001)
	expectClosed(t, c)
	st := m.StatsFor(ctrl.ControlID())
	if st.Pending != 0 || st.Active != 0 || st.Queued != 0 || st.Counters.QuotaDrops != 1 {
		t.Fatalf("stats after OPEN enqueue failure = %+v", st)
	}
	if ctrl.cancelCount() != 0 {
		t.Fatal("CANCEL sent for a session whose OPEN was never queued")
	}
	// Since reservation was released, capacity is available again.
	ctrl.mu.Lock()
	ctrl.enqueueFail = false
	ctrl.mu.Unlock()
	c2, _ := acceptPeer(t, m, r, 45002)
	_ = c2
	opens := ctrl.takeOpens()
	if len(opens) != 1 || opens[0].PeerPort != 45002 {
		t.Fatalf("capacity not released after OPEN failure: %+v", opens)
	}
}

func TestPendingQuotaAndControlPause(t *testing.T) {
	limits := baseLimits()
	limits.MaxSessions = 4
	limits.MaxPending = 1
	limits.MaxQueued = 0
	ctrl := newFakeControl(limits)
	node := NodeLimits{MaxSessions: 4, MaxPending: 2, MaxQueued: 2, QueueTimeoutMs: 1000}
	m := newTestManager(LimitsProviderFunc(func() NodeLimits { return node }), Options{})
	t.Cleanup(m.Stop)
	r := registerRule(m, ctrl, "r1", 4)
	c1, _ := acceptPeer(t, m, r, 46001)
	_ = c1
	opens := ctrl.takeOpens()
	if len(opens) != 1 {
		t.Fatalf("expected 1 OPEN")
	}
	// Device pending limit (1) reached; queue disabled at device layer -> reject.
	c2, _ := acceptPeer(t, m, r, 46002)
	expectClosed(t, c2)
	st := m.StatsFor(ctrl.ControlID())
	if st.Pending != 1 || st.Counters.QuotaDrops != 1 {
		t.Fatalf("stats after pending quota reject = %+v", st)
	}
	// Control heartbeat pause: AdmissionAllowed false rejects new connections
	// without consuming quota; existing pending stays.
	ctrl.mu.Lock()
	ctrl.allowed = false
	ctrl.mu.Unlock()
	c3, _ := acceptPeer(t, m, r, 46003)
	expectClosed(t, c3)
	st = m.StatsFor(ctrl.ControlID())
	if st.Pending != 1 || st.Counters.QuotaDrops != 1 {
		t.Fatalf("paused control changed stats: %+v", st)
	}
	// Queue drop hook closes queued entries only.
	ctrl.mu.Lock()
	ctrl.allowed = true
	ctrl.mu.Unlock()
	// Free pending and ensure cleanup.
	m.HandleOpenError(ctrl.ControlID(), opens[0].SessionID, "TEST")
	st = m.StatsFor(ctrl.ControlID())
	if st.Pending != 0 {
		t.Fatalf("pending not released: %+v", st)
	}
}

func expectClosed(t *testing.T, c *net.TCPConn) {
	t.Helper()
	expectClosedWithin(t, c, time.Second)
}

func expectClosedWithin(t *testing.T, c *net.TCPConn, d time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 8)
	_, err := c.Read(buf)
	if err == nil {
		t.Fatal("expected connection to be closed")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("connection not closed within %v", d)
	}
}
