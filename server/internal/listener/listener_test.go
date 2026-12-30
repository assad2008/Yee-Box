package listener

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

var errnoEMFILE error = syscall.EMFILE

func waitAccept(t *testing.T, ch <-chan accepted) accepted {
	t.Helper()
	select {
	case a := <-ch:
		return a
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for accept callback")
		return accepted{}
	}
}

type accepted struct {
	route  Route
	remote netip.AddrPort
	conn   *net.TCPConn
}

func TestBindAcceptCloseSnapshot(t *testing.T) {
	m := NewManager(4, nil)
	ch := make(chan accepted, 4)
	m.SetOnAccept(func(r Route, c *net.TCPConn, remote netip.AddrPort) {
		ch <- accepted{route: r, remote: remote, conn: c}
	})
	// Ask the OS for a free port, then release it for the manager to bind.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	l, err := m.Bind(netip.MustParseAddr("127.0.0.1"), port, Route{
		ControlID: "0123456789abcdef0123456789abcdef", DeviceID: "box-01", RuleID: "lab-web", Gen: 3, Handle: "opaque",
	})
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if l.Route().Instance == 0 || l.Route().Port != port || l.Route().Gen != 3 || l.Route().Handle != "opaque" {
		t.Fatalf("route not pinned: %+v", l.Route())
	}
	snap := m.Snapshot()
	if len(snap) != 1 || snap[0].Started || snap[0].Route.RuleID != "lab-web" {
		t.Fatalf("unexpected snapshot before start: %+v", snap)
	}
	if m.Used() != 1 {
		t.Fatalf("used = %d", m.Used())
	}
	l.Start()
	l.Start() // idempotent
	snap = m.Snapshot()
	if len(snap) != 1 || !snap[0].Started || snap[0].StartedAt.IsZero() {
		t.Fatalf("unexpected snapshot after start: %+v", snap)
	}
	c, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	a := waitAccept(t, ch)
	if a.route.Instance != l.Instance() || a.route.RuleID != "lab-web" || a.route.Gen != 3 || a.route.ControlID == "" {
		t.Fatalf("accept route mismatch: %+v", a.route)
	}
	if !a.remote.Addr().Is4() || a.remote.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("unexpected remote %v", a.remote)
	}
	// Connection works bidirectionally.
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := a.conn.Read(buf); err != nil || string(buf) != "hi" {
		t.Fatalf("read from accepted conn: %q %v", buf, err)
	}
	_ = a.conn.Close()
	_ = c.Close()

	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if len(m.Snapshot()) != 0 || m.Used() != 0 {
		t.Fatalf("listener not released: snap=%v used=%d", m.Snapshot(), m.Used())
	}
	// Port is free again.
	ln2, err := net.Listen("tcp4", l.Addr().String())
	if err != nil {
		t.Fatalf("port not free after Close: %v", err)
	}
	ln2.Close()
}

func TestBindPortInUse(t *testing.T) {
	m := NewManager(4, nil)
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	l, err := m.Bind(netip.MustParseAddr("127.0.0.1"), port, Route{RuleID: "r1"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, err = m.Bind(netip.MustParseAddr("127.0.0.1"), port, Route{RuleID: "r2"})
	var le *Error
	if !errors.As(err, &le) || le.Code != CodePortInUse {
		t.Fatalf("expected PORT_IN_USE from port table, got %v", err)
	}
	if m.Used() != 1 {
		t.Fatalf("failed bind leaked slot: used=%d", m.Used())
	}

	// OS-level port conflict (another process holds the port).
	ext, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ext.Close()
	extPort := ext.Addr().(*net.TCPAddr).Port
	_, err = m.Bind(netip.MustParseAddr("127.0.0.1"), extPort, Route{RuleID: "r3"})
	if !errors.As(err, &le) || le.Code != CodePortInUse {
		t.Fatalf("expected PORT_IN_USE from OS, got %v", err)
	}
	if m.Used() != 1 {
		t.Fatalf("failed OS bind leaked slot: used=%d", m.Used())
	}
}

func TestListenerBudget(t *testing.T) {
	m := NewManager(1, nil)
	freePort := func() int {
		ln, _ := net.Listen("tcp4", "127.0.0.1:0")
		p := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		return p
	}
	p1, p2 := freePort(), freePort()
	l1, err := m.Bind(netip.MustParseAddr("127.0.0.1"), p1, Route{RuleID: "r1"})
	if err != nil {
		t.Fatal(err)
	}
	if m.Used() != 1 {
		t.Fatalf("used=%d", m.Used())
	}
	_, err = m.Bind(netip.MustParseAddr("127.0.0.1"), p2, Route{RuleID: "r2"})
	var le *Error
	if !errors.As(err, &le) || le.Code != CodeListenerFailed {
		t.Fatalf("expected LISTENER_FAILED over budget, got %v", err)
	}
	if m.Used() != 1 {
		t.Fatalf("rejected bind changed used=%d", m.Used())
	}
	// Closing the first frees the slot and the port.
	if err := l1.Close(); err != nil {
		t.Fatal(err)
	}
	if m.Used() != 0 {
		t.Fatalf("used after close=%d", m.Used())
	}
	l2, err := m.Bind(netip.MustParseAddr("127.0.0.1"), p1, Route{RuleID: "r2"})
	if err != nil {
		t.Fatalf("rebind after close: %v", err)
	}
	defer l2.Close()
	// Raising capacity allows more.
	m.SetCapacity(3)
	if m.Capacity() != 3 {
		t.Fatalf("capacity=%d", m.Capacity())
	}
	l3, err := m.Bind(netip.MustParseAddr("127.0.0.1"), p2, Route{RuleID: "r3"})
	if err != nil {
		t.Fatalf("bind after capacity raise: %v", err)
	}
	defer l3.Close()
}

func TestCloseSuppressesFailureCallback(t *testing.T) {
	m := NewManager(2, nil)
	failed := make(chan Route, 1)
	m.SetOnFailure(func(r Route, code string) { failed <- r })
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	l, err := m.Bind(netip.MustParseAddr("127.0.0.1"), port, Route{RuleID: "r1"})
	if err != nil {
		t.Fatal(err)
	}
	l.Start()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-failed:
		t.Fatalf("Close triggered failure callback: %+v", r)
	case <-time.After(100 * time.Millisecond):
	}
	if len(m.Snapshot()) != 0 || m.Used() != 0 {
		t.Fatalf("closed listener still tracked")
	}
}

func TestUnexpectedFailureCallbackAndRebind(t *testing.T) {
	m := NewManager(2, nil)
	failed := make(chan struct {
		route Route
		code  string
	}, 2)
	m.SetOnFailure(func(r Route, code string) {
		failed <- struct {
			route Route
			code  string
		}{r, code}
	})
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	l, err := m.Bind(netip.MustParseAddr("127.0.0.1"), port, Route{ControlID: "c1", DeviceID: "d1", RuleID: "r1", Gen: 7})
	if err != nil {
		t.Fatal(err)
	}
	l.Start()
	if !l.ForceFailure() {
		t.Fatal("ForceFailure returned false")
	}
	select {
	case f := <-failed:
		if f.code != CodeListenerFailed || f.route.Instance != l.Instance() || f.route.RuleID != "r1" || f.route.Gen != 7 {
			t.Fatalf("unexpected failure callback: %+v", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("failure callback not invoked")
	}
	// Manager removed the entry and released the slot before callback.
	if len(m.Snapshot()) != 0 || m.Used() != 0 {
		t.Fatalf("failed listener not cleaned up: snap=%v used=%d", m.Snapshot(), m.Used())
	}
	// Closing a failed listener is a no-op and does not fire another callback.
	_ = l.Close()
	select {
	case f := <-failed:
		t.Fatalf("unexpected second callback: %+v", f)
	case <-time.After(50 * time.Millisecond):
	}
	// Port can be rebound immediately.
	l2, err := m.Bind(netip.MustParseAddr("127.0.0.1"), port, Route{RuleID: "r2"})
	if err != nil {
		t.Fatalf("rebind after failure: %v", err)
	}
	defer l2.Close()
	if l2.Instance() == l.Instance() {
		t.Fatal("new listener reused instance id")
	}
}

func TestTemporaryAcceptErrorClassification(t *testing.T) {
	if !isTemporaryAcceptError(errors.New("x")) {
		// plain errors are permanent
	} else {
		t.Fatal("plain error reported temporary")
	}
	if !isTemporaryAcceptError(&net.OpError{Op: "accept", Err: errnoEMFILE}) {
		t.Fatal("EMFILE not classified temporary")
	}
	if isTemporaryAcceptError(net.ErrClosed) {
		t.Fatal("net.ErrClosed must be permanent/closed")
	}
	if MinAcceptBackoff != 50*time.Millisecond || MaxAcceptBackoff != time.Second {
		t.Fatal("backoff constants changed")
	}
}

func TestCloseAll(t *testing.T) {
	m := NewManager(4, nil)
	freePort := func() int {
		ln, _ := net.Listen("tcp4", "127.0.0.1:0")
		p := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		return p
	}
	l1, err := m.Bind(netip.MustParseAddr("127.0.0.1"), freePort(), Route{RuleID: "r1"})
	if err != nil {
		t.Fatal(err)
	}
	l1.Start()
	l2, err := m.Bind(netip.MustParseAddr("127.0.0.1"), freePort(), Route{RuleID: "r2"})
	if err != nil {
		t.Fatal(err)
	}
	m.CloseAll()
	if len(m.Snapshot()) != 0 || m.Used() != 0 {
		t.Fatal("CloseAll did not release listeners")
	}
	if _, err := m.Bind(netip.MustParseAddr("127.0.0.1"), freePort(), Route{RuleID: "r3"}); err == nil {
		t.Fatal("Bind after CloseAll succeeded")
	}
	_ = l2
}
