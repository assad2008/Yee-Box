package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"yeebox/server/internal/listener"
	"yeebox/server/internal/protocol"
)

func listenerRouteFor(instance uint64, controlID, ruleID string, gen uint32, port int) listener.Route {
	return listener.Route{
		Instance: instance, ControlID: controlID, DeviceID: "box-01",
		RuleID: ruleID, Gen: gen, Port: port,
	}
}

func readCancelsUntilRuleResult(t *testing.T, dev *mockDevice, timeout time.Duration) ([]*protocol.Cancel, *protocol.RuleResult) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var cancels []*protocol.Cancel
	for {
		msg, err := dev.nextEvent(time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for RULE_RESULT (cancels so far %d): %v", len(cancels), err)
		}
		switch m := msg.(type) {
		case *protocol.Cancel:
			cancels = append(cancels, m)
		case *protocol.RuleResult:
			return cancels, m
		case *protocol.RuleDown:
			// keep collecting; callers checking rule-down use dedicated helper
			t.Fatalf("unexpected RULE_DOWN while waiting for RULE_RESULT")
		default:
			t.Fatalf("unexpected event while waiting for RULE_RESULT: %#v", msg)
		}
	}
}

func waitConnClosed(t *testing.T, conn net.Conn, timeout time.Duration) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 64)
	for {
		_, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("connection not closed within %v", timeout)
			}
			return
		}
	}
}

func TestHeartbeatPauseDropsQueuesAndDeadCloses(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	spec.QueueTimeoutMs = 2000
	env := newTestEnv(t, spec, func(o *Options) {
		o.PauseAfter = 300 * time.Millisecond
		o.DeadAfter = 1500 * time.Millisecond
		o.WatchdogInterval = 10 * time.Millisecond
		o.PairTimeout = 5 * time.Second
	})
	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if ack.HeartbeatSec != 15 || ack.DeadSec != 45 {
		t.Fatalf("AUTH_OK heartbeat fields must be 15/45: %+v", ack)
	}
	res := dev.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 1)})
	if resultByID(t, res, "r1").Code != "OK" {
		t.Fatalf("rule failed: %+v", res)
	}
	// c1 pending (OPEN), c2 queued (rule maxSessions=1).
	c1 := dialPublic(t, p)
	open1 := readOpen(t, dev, time.Second)
	c2 := dialPublic(t, p)
	// Ensure c2 reached the queue (no second OPEN).
	expectNoControlEvent(t, dev, 100*time.Millisecond)

	// Wait past the 300ms pause threshold without sending PING.
	time.Sleep(420 * time.Millisecond)
	// Queued connection is dropped when the control pauses.
	waitConnClosed(t, c2, time.Second)
	_ = c2.Close()
	// Pending session is not torn down while paused.
	_ = c1.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := c1.Read(buf); err == nil {
		t.Fatal("pending public connection unexpectedly had data")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("pending public connection closed on pause: %v", err)
	}
	_ = c1.SetReadDeadline(time.Time{})

	// New public connections are rejected while paused (no OPEN sent).
	cNew := dialPublic(t, p)
	expectPublicClosed(t, cNew, time.Second)
	_ = cNew.Close()
	expectNoControlEvent(t, dev, 100*time.Millisecond)

	// A valid PING clears the pause; PONG echoes requestId.
	dev.ping()
	// The already-announced pending session can still bind (BIND during resumed state).
	data1 := env.dialData()
	msg, err := bindData(t, data1, &protocol.Bind{
		ReqID: 1, ControlID: open1.ControlID, RuleID: open1.RuleID, Gen: open1.Gen,
		SessionID: open1.SessionID, Ticket: open1.Ticket,
	})
	if err != nil {
		t.Fatalf("BIND after resume: %v", err)
	}
	if _, ok := msg.(*protocol.Ready); !ok {
		t.Fatalf("expected READY, got %#v", msg)
	}
	// New connection after PING is admitted again.
	c3 := dialPublic(t, p)
	// rule maxSessions=1 and c1 is active -> c3 is queued; cancel c1 first? Instead
	// verify the pending->active transition freed pending quota but session quota
	// is still occupied. Cancel c1 and expect c3 to be dispatched.
	if err := dev.write(&protocol.Cancel{SessionID: open1.SessionID, Code: "USER_CANCEL"}); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, c1, time.Second)
	waitConnClosed(t, data1, time.Second)
	open3 := readOpen(t, dev, time.Second)
	_ = c3.Close()
	dev.write(&protocol.Cancel{SessionID: open3.SessionID, Code: "USER_CANCEL"})
	<-time.After(50 * time.Millisecond)

	// Stop sending PING: after DeadAfter (1500ms) the control generation closes
	// and its listeners are revoked.
	deadline := time.Now().Add(4 * time.Second)
	for {
		if env.app.ControlByDevice("box-01") == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("control not closed after heartbeat dead timeout")
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitConnClosed(t, dev.conn, time.Second)
	if snap := env.app.ListenersSnapshot(); len(snap) != 0 {
		t.Fatalf("listeners not revoked on heartbeat death: %+v", snap)
	}
	if _, err := net.DialTimeout("tcp4", "127.0.0.1:"+itoa(p), 300*time.Millisecond); err == nil {
		t.Fatal("business listener still accepting after control death")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestQueueFullTimeoutAndWakeup(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	spec.MaxSessions = 2
	spec.MaxPending = 2
	spec.MaxQueued = 2
	spec.NodeMaxSessions = 4
	spec.NodeMaxPending = 2
	spec.NodeMaxQueued = 2
	spec.QueueTimeoutMs = 250
	env := newTestEnv(t, spec, func(o *Options) {
		o.PairTimeout = 5 * time.Second
		o.StatsInterval = 50 * time.Millisecond
	})
	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if ack.Limits.MaxQueued != 2 || ack.Limits.QueueTimeoutMs != 250 {
		t.Fatalf("limits = %+v", ack.Limits)
	}
	// rule maxSessions=1 forces queueing even though device has 2 sessions.
	res := dev.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 1)})
	if resultByID(t, res, "r1").Code != "OK" {
		t.Fatalf("rule failed: %+v", res)
	}

	// c1 reserves the single rule session.
	c1 := dialPublic(t, p)
	open1 := readOpen(t, dev, time.Second)
	// c2 and c3 fill the two device queue slots. c4 must be rejected immediately.
	c2 := dialPublic(t, p)
	c3 := dialPublic(t, p)
	c4 := dialPublic(t, p)
	expectPublicClosed(t, c4, time.Second)
	_ = c4.Close()
	expectNoControlEvent(t, dev, 100*time.Millisecond)

	// c2 and c3 time out after ~250ms; c1 stays pending.
	waitConnClosed(t, c2, time.Second)
	waitConnClosed(t, c3, time.Second)
	_ = c2.Close()
	_ = c3.Close()
	// No OPEN was ever sent for timed-out queued connections.
	expectNoControlEvent(t, dev, 80*time.Millisecond)
	dev.ping()
	st := dev.waitForStats(func(s *protocol.Stats) bool { return s.QueueTimeouts >= 2 && s.QuotaDrops >= 1 }, 2*time.Second)
	if st.QueueTimeouts < 2 || st.QuotaDrops < 1 || st.Pending != 1 || st.Active != 0 || st.Queued != 0 {
		t.Fatalf("stats after queue timeout/full = %+v", st)
	}
	// OPEN_ERROR releases the pending session; public socket closes.
	if err := dev.write(&protocol.OpenError{SessionID: open1.SessionID, Code: "TARGET_REFUSED"}); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, c1, time.Second)
	_ = c1.Close()
	// No CANCEL is echoed for an OPEN_ERROR initiated by the device.
	expectNoControlEvent(t, dev, 120*time.Millisecond)
	dev.ping()
	st = dev.waitForStats(func(s *protocol.Stats) bool { return s.Pending == 0 }, 2*time.Second)
	if st.Active != 0 || st.Pending != 0 {
		t.Fatalf("stats after OPEN_ERROR = %+v", st)
	}

	// Wakeup path: c5 pending, c6 queued; OPEN_ERROR(c5) dequeues and announces c6.
	c5 := dialPublic(t, p)
	open5 := readOpen(t, dev, time.Second)
	c6 := dialPublic(t, p)
	expectNoControlEvent(t, dev, 30*time.Millisecond)
	if err := dev.write(&protocol.OpenError{SessionID: open5.SessionID, Code: "TARGET_REFUSED"}); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, c5, time.Second)
	open6 := readOpen(t, dev, time.Second)
	if open6.SessionID == open5.SessionID || open6.RuleID != "r1" || open6.Gen != 1 {
		t.Fatalf("unexpected OPEN after dequeue: %+v", open6)
	}
	// Paired c6 becomes active; pending quota released but session quota kept.
	data6, _ := bindForOpen(t, env, open6, 5)
	dev.ping()
	st = dev.waitForStats(func(s *protocol.Stats) bool { return s.Active == 1 && s.Pending == 0 }, 2*time.Second)
	if st.Active != 1 || st.Pending != 0 || st.Queued != 0 {
		t.Fatalf("stats with active c6 = %+v", st)
	}
	// Device CANCEL terminates the active session and closes both sockets.
	if err := dev.write(&protocol.Cancel{SessionID: open6.SessionID, Code: "USER_CANCEL"}); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, c6, time.Second)
	waitConnClosed(t, data6, time.Second)
	_ = c6.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		ss := env.app.SessionStats(ack.ControlID)
		if ss.Active == 0 && ss.Pending == 0 && ss.Queued == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats after active cancel = %+v", ss)
		}
		time.Sleep(5 * time.Millisecond)
	}
	dev.ping()
}

func TestPairingBindSemantics(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	spec.MaxSessions = 2
	spec.MaxPending = 2
	spec.QueueTimeoutMs = 500
	env := newTestEnv(t, spec, func(o *Options) {
		o.PairTimeout = 1200 * time.Millisecond
		o.BindReadyTimeout = 300 * time.Millisecond
		o.StatsInterval = 40 * time.Millisecond
	})
	dev := env.newMockDevice()
	dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	res := dev.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 2)})
	if resultByID(t, res, "r1").Code != "OK" {
		t.Fatalf("rule failed: %+v", res)
	}

	// 1. Pending pair timeout -> CANCEL PAIR_TIMEOUT + public closed + stats.
	c1 := dialPublic(t, p)
	open1 := readOpen(t, dev, time.Second)
	msg := expectControlEventType(t, dev, 3*time.Second, func(m protocol.Message) bool {
		c, ok := m.(*protocol.Cancel)
		return ok && c.SessionID == open1.SessionID && c.Code == "PAIR_TIMEOUT"
	}, "CANCEL PAIR_TIMEOUT")
	_ = msg
	waitConnClosed(t, c1, time.Second)
	_ = c1.Close()
	dev.ping()
	st := dev.waitForStats(func(s *protocol.Stats) bool { return s.PairTimeouts >= 1 }, 2*time.Second)
	if st.PairTimeouts < 1 || st.Pending != 0 {
		t.Fatalf("stats after pair timeout = %+v", st)
	}
	// Expired/late BIND for the timed-out session is rejected and cannot revive it.
	late := env.dialData()
	bmsg, berr := bindData(t, late, &protocol.Bind{ReqID: 1, ControlID: open1.ControlID, RuleID: "r1", Gen: 1, SessionID: open1.SessionID, Ticket: open1.Ticket})
	if berr != nil {
		t.Fatalf("late BIND read: %v", berr)
	}
	if em, ok := bmsg.(*protocol.ErrorMsg); !ok || em.Code != "TICKET_INVALID" || em.Retryable {
		t.Fatalf("late BIND response = %#v", bmsg)
	}
	_ = late.Close()

	// 2. Wrong ticket does not consume the legitimate pending session.
	c2 := dialPublic(t, p)
	open2 := readOpen(t, dev, time.Second)
	wrongTicket := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	if wrongTicket == open2.Ticket || !protocol.ValidTicket(wrongTicket) {
		t.Fatalf("bad test ticket %q", wrongTicket)
	}
	badConn := env.dialData()
	bmsg, berr = bindData(t, badConn, &protocol.Bind{ReqID: 7, ControlID: open2.ControlID, RuleID: "r1", Gen: 1, SessionID: open2.SessionID, Ticket: wrongTicket})
	if berr != nil {
		t.Fatalf("wrong-ticket BIND read: %v", berr)
	}
	if em, ok := bmsg.(*protocol.ErrorMsg); !ok || em.Code != "TICKET_INVALID" || em.ReqID != 7 || em.Retryable {
		t.Fatalf("wrong-ticket response = %#v", bmsg)
	}
	waitConnClosed(t, badConn, time.Second)
	_ = badConn.Close()
	// Legitimate session still pending: correct BIND succeeds with READY.
	goodConn, ready := bindForOpen(t, env, open2, 8)
	if ready.SessionID != open2.SessionID {
		t.Fatalf("READY session mismatch")
	}
	// 3. Duplicate BIND while active is rejected and does not disturb the active session.
	dupConn := env.dialData()
	bmsg, berr = bindData(t, dupConn, &protocol.Bind{ReqID: 9, ControlID: open2.ControlID, RuleID: "r1", Gen: 1, SessionID: open2.SessionID, Ticket: open2.Ticket})
	if berr != nil {
		t.Fatalf("duplicate BIND read: %v", berr)
	}
	if em, ok := bmsg.(*protocol.ErrorMsg); !ok || em.Code != "TICKET_INVALID" || em.ReqID != 9 {
		t.Fatalf("duplicate BIND response = %#v", bmsg)
	}
	_ = dupConn.Close()
	// Active session still works: device CANCEL closes public + original data.
	if err := dev.write(&protocol.Cancel{SessionID: open2.SessionID, Code: "USER_CANCEL"}); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, c2, time.Second)
	waitConnClosed(t, goodConn, time.Second)
	_ = c2.Close()
	// Late duplicate BIND after cancellation does not revive.
	late2 := env.dialData()
	bmsg, berr = bindData(t, late2, &protocol.Bind{ReqID: 10, ControlID: open2.ControlID, RuleID: "r1", Gen: 1, SessionID: open2.SessionID, Ticket: open2.Ticket})
	if berr != nil {
		t.Fatalf("late2 BIND read: %v", berr)
	}
	if em, ok := bmsg.(*protocol.ErrorMsg); !ok || em.Code != "TICKET_INVALID" || em.ReqID != 10 {
		t.Fatalf("late2 BIND response = %#v", bmsg)
	}
	_ = late2.Close()

	// 4. CANCEL from device for an active session closes both sockets, no echo.
	c4 := dialPublic(t, p)
	open4 := readOpen(t, dev, time.Second)
	data4, _ := bindForOpen(t, env, open4, 11)
	if err := dev.write(&protocol.Cancel{SessionID: open4.SessionID, Code: "USER_CANCEL"}); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, c4, time.Second)
	waitConnClosed(t, data4, time.Second)
	_ = c4.Close()
	expectNoControlEvent(t, dev, 150*time.Millisecond)

	// 5. Invalid first frame on the data TLS connection closes without READY.
	badFirst := env.dialData()
	_ = badFirst.SetWriteDeadline(time.Now().Add(time.Second))
	if err := protocol.WriteFrame(badFirst, &protocol.Ping{ReqID: 1}); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, badFirst, time.Second)
	_ = badFirst.Close()

	dev.ping()
}

func TestRuleUpdatePortReuseAndUnchangedSession(t *testing.T) {
	ports := freePorts(t, 2)
	p1, p2 := ports[0], ports[1]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 2
	spec.MaxSessions = 4
	spec.MaxPending = 2
	spec.MaxQueued = 2
	env := newTestEnv(t, spec, func(o *Options) { o.PairTimeout = 3 * time.Second })
	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	r1 := standardRule("r1", 1, p1, nil, 1)
	r2 := standardRule("r2", 1, p2, nil, 1)
	res := dev.mustRuleSync(1, []protocol.Rule{r1, r2})
	if resultByID(t, res, "r1").Code != "OK" || resultByID(t, res, "r2").Code != "OK" {
		t.Fatalf("rev1 rules failed: %+v", res)
	}
	// Active session on r2 (bound, relaying).
	c2 := dialPublic(t, p2)
	openR2 := readOpen(t, dev, time.Second)
	data2, _ := bindForOpen(t, env, openR2, 1)
	// Pending session on r1.
	c1 := dialPublic(t, p1)
	openR1 := readOpen(t, dev, time.Second)
	if openR1.RuleID != "r1" {
		// Order of accepts between ports is deterministic per listener; r1 was dialed second.
		t.Fatalf("expected OPEN for r1, got %+v", openR1)
	}

	// rev2: r1 changes port p1->p2 with gen=2; r2 is removed. Port p2 must be
	// atomically reused after r2 is revoked.
	dev.write(&protocol.RuleSync{ReqID: dev.reqID(), Rev: 2, Rules: []protocol.Rule{standardRule("r1", 2, p2, nil, 1)}})
	cancels, res2 := readCancelsUntilRuleResult(t, dev, 3*time.Second)
	if len(cancels) != 2 {
		t.Fatalf("expected 2 CANCELs on rule change, got %d: %+v", len(cancels), cancels)
	}
	cancelIDs := map[string]string{}
	for _, c := range cancels {
		cancelIDs[c.SessionID] = c.Code
		if c.Code != "STALE_RULE" {
			t.Errorf("unexpected CANCEL code %s", c.Code)
		}
	}
	if cancelIDs[openR1.SessionID] != "STALE_RULE" || cancelIDs[openR2.SessionID] != "STALE_RULE" {
		t.Fatalf("CANCELs missing expected sessions: %+v", cancelIDs)
	}
	if len(res2.Results) != 1 || res2.Results[0].ID != "r1" || res2.Results[0].Gen != 2 || res2.Results[0].Code != "OK" ||
		res2.Results[0].BoundPort == nil || *res2.Results[0].BoundPort != p2 {
		t.Fatalf("rev2 result = %+v", res2)
	}
	waitConnClosed(t, c1, time.Second)
	waitConnClosed(t, c2, time.Second)
	waitConnClosed(t, data2, time.Second)
	_ = c1.Close()
	_ = c2.Close()
	snap := env.app.ListenersSnapshot()
	if len(snap) != 1 || snap[0].Route.Port != p2 || snap[0].Route.Gen != 2 || snap[0].Route.RuleID != "r1" {
		t.Fatalf("listener snapshot after rev2 = %+v", snap)
	}
	// Old port p1 must be released; new p2 accepts OPEN with gen 2.
	if c, err := net.DialTimeout("tcp4", "127.0.0.1:"+itoa(p1), 300*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("old port p1 still accepting after rule moved")
	}
	cNew := dialPublic(t, p2)
	openNew := readOpen(t, dev, time.Second)
	if openNew.RuleID != "r1" || openNew.Gen != 2 {
		t.Fatalf("OPEN after port reuse = %+v", openNew)
	}

	// rev3: r1 unchanged (gen2, same fields) keeps its pending session; add r2 on p1 with gen=3.
	dev.write(&protocol.RuleSync{ReqID: dev.reqID(), Rev: 3, Rules: []protocol.Rule{
		standardRule("r1", 2, p2, nil, 1),
		standardRule("r2", 3, p1, nil, 1),
	}})
	_, res3 := readCancelsUntilRuleResult(t, dev, 3*time.Second)
	if resultByID(t, res3, "r1").Code != "OK" || *resultByID(t, res3, "r1").BoundPort != p2 {
		t.Fatalf("r1 result changed on unchanged snapshot: %+v", res3)
	}
	if resultByID(t, res3, "r2").Code != "OK" || *resultByID(t, res3, "r2").BoundPort != p1 {
		t.Fatalf("r2 add failed: %+v", res3)
	}
	// Pending session from rev2 can still bind after rev3.
	dataNew, _ := bindForOpen(t, env, openNew, 22)
	if err := dev.write(&protocol.Cancel{SessionID: openNew.SessionID, Code: "USER_CANCEL"}); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, cNew, time.Second)
	waitConnClosed(t, dataNew, time.Second)
	_ = cNew.Close()
	dev.ping()
	_ = ack
}

func TestUnchangedRuleSurvivesOtherRuleChangeAndListenerFailure(t *testing.T) {
	ports := freePorts(t, 2)
	p1, p2 := ports[0], ports[1]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 2
	spec.MaxSessions = 4
	spec.MaxPending = 2
	spec.MaxQueued = 2
	env := newTestEnv(t, spec, func(o *Options) {
		o.PairTimeout = 3 * time.Second
		o.StatsInterval = 60 * time.Millisecond
	})
	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	rules := []protocol.Rule{standardRule("r1", 1, p1, nil, 1), standardRule("r2", 1, p2, nil, 2)}
	body, err := json.Marshal(&protocol.RuleSync{Rev: 1, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.writeRaw(protocol.TypeRuleSync, 50, body); err != nil {
		t.Fatal(err)
	}
	msg, err := dev.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res1, ok := msg.(*protocol.RuleResult)
	if !ok || res1.Rev != 1 || res1.ReqID != 50 || resultByID(t, res1, "r1").Code != "OK" || resultByID(t, res1, "r2").Code != "OK" {
		t.Fatalf("rev1 result = %#v", msg)
	}
	var oldInstance uint64
	for _, info := range env.app.ListenersSnapshot() {
		if info.Route.Port == p1 {
			oldInstance = info.Route.Instance
		}
	}
	if oldInstance == 0 {
		t.Fatal("p1 listener missing")
	}
	// Pending session on r1.
	c1 := dialPublic(t, p1)
	open1 := readOpen(t, dev, time.Second)

	// Trigger an unexpected listener failure on p1.
	if !env.app.ForceListenerFailure(p1) {
		t.Fatal("ForceListenerFailure returned false")
	}
	var gotCancel *protocol.Cancel
	var gotDown *protocol.RuleDown
	deadline := time.Now().Add(3 * time.Second)
	for gotDown == nil {
		m, err := dev.nextEvent(time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for RULE_DOWN: %v", err)
		}
		switch v := m.(type) {
		case *protocol.Cancel:
			gotCancel = v
		case *protocol.RuleDown:
			gotDown = v
		case *protocol.RuleResult:
			t.Fatalf("unexpected RULE_RESULT")
		}
	}
	if gotDown.ControlID != ack.ControlID || gotDown.RuleID != "r1" || gotDown.Gen != 1 || gotDown.Code != "LISTENER_FAILED" {
		t.Fatalf("bad RULE_DOWN: %+v", gotDown)
	}
	if gotCancel == nil || gotCancel.SessionID != open1.SessionID || gotCancel.Code != "LISTENER_FAILED" {
		t.Fatalf("expected CANCEL LISTENER_FAILED, got %+v", gotCancel)
	}
	waitConnClosed(t, c1, time.Second)
	_ = c1.Close()
	// Only r2's listener remains; control stays online.
	snap := env.app.ListenersSnapshot()
	if len(snap) != 1 || snap[0].Route.Port != p2 {
		t.Fatalf("listeners after r1 failure = %+v", snap)
	}
	dev.ping()

	// Retransmitting the identical rev1 snapshot returns cached results with r1
	// updated to LISTENER_FAILED (no re-execution).
	if err := dev.writeRaw(protocol.TypeRuleSync, 50, body); err != nil {
		t.Fatal(err)
	}
	msg, err = dev.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resRetry, ok := msg.(*protocol.RuleResult)
	if !ok || resRetry.Rev != 1 || resRetry.ReqID != 50 {
		t.Fatalf("retransmit response = %#v", msg)
	}
	r1Res := resultByID(t, resRetry, "r1")
	if r1Res.Code != "LISTENER_FAILED" || r1Res.BoundPort != nil {
		t.Fatalf("cached result for failed r1 = %+v", r1Res)
	}
	if r2Res := resultByID(t, resRetry, "r2"); r2Res.Code != "OK" || r2Res.BoundPort == nil || *r2Res.BoundPort != p2 {
		t.Fatalf("cached result for r2 = %+v", r2Res)
	}

	// A new snapshot that keeps r1 unchanged (same gen/fields) keeps it frozen
	// with LISTENER_FAILED; r2 remains OK.
	dev.write(&protocol.RuleSync{ReqID: dev.reqID(), Rev: 2, Rules: []protocol.Rule{
		standardRule("r1", 1, p1, nil, 1),
		standardRule("r2", 1, p2, nil, 2),
	}})
	msg, err = dev.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res2, ok := msg.(*protocol.RuleResult)
	if !ok {
		t.Fatalf("expected RULE_RESULT, got %#v", msg)
	}
	if r := resultByID(t, res2, "r1"); r.Code != "LISTENER_FAILED" || r.BoundPort != nil {
		t.Fatalf("unchanged frozen r1 must stay failed: %+v", r)
	}
	if r := resultByID(t, res2, "r2"); r.Code != "OK" || r.BoundPort == nil || *r.BoundPort != p2 {
		t.Fatalf("unchanged r2 must stay OK: %+v", r)
	}

	// Retry r1 with new gen == rev (3); it binds p1 again. r2 stays unchanged.
	dev.write(&protocol.RuleSync{ReqID: dev.reqID(), Rev: 3, Rules: []protocol.Rule{
		standardRule("r1", 3, p1, nil, 1),
		standardRule("r2", 1, p2, nil, 2),
	}})
	msg, err = dev.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res3, ok := msg.(*protocol.RuleResult)
	if !ok {
		t.Fatalf("expected RULE_RESULT, got %#v", msg)
	}
	if r := resultByID(t, res3, "r1"); r.Code != "OK" || r.BoundPort == nil || *r.BoundPort != p1 {
		t.Fatalf("r1 retry failed: %+v", r)
	}
	if r := resultByID(t, res3, "r2"); r.Code != "OK" || r.BoundPort == nil || *r.BoundPort != p2 {
		t.Fatalf("r2 result = %+v", r)
	}
	var newInstance uint64
	for _, info := range env.app.ListenersSnapshot() {
		if info.Route.Port == p1 {
			newInstance = info.Route.Instance
		}
	}
	if newInstance == 0 || newInstance == oldInstance {
		t.Fatalf("expected new listener instance on p1, old=%d new=%d", oldInstance, newInstance)
	}
	// A delayed failure callback from the old closed listener must be ignored.
	env.app.onListenerFailure(listenerRouteFor(oldInstance, ack.ControlID, "r1", 1, p1), "LISTENER_FAILED")
	expectNoControlEvent(t, dev, 150*time.Millisecond)
	if snap := env.app.ListenersSnapshot(); len(snap) != 2 {
		t.Fatalf("old listener failure disturbed current listeners: %+v", snap)
	}
	// New p1 accepts and produces OPEN with gen 3.
	cNew := dialPublic(t, p1)
	openNew := readOpen(t, dev, time.Second)
	if openNew.RuleID != "r1" || openNew.Gen != 3 {
		t.Fatalf("OPEN after retry = %+v", openNew)
	}
	_ = cNew.Close()
	dev.write(&protocol.Cancel{SessionID: openNew.SessionID, Code: "TEST"})
	dev.ping()
}

func TestDataRSTAndProtocolErrorHandling(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	spec.MaxQueued = 1
	spec.QueueTimeoutMs = 500
	env := newTestEnv(t, spec, func(o *Options) {
		o.PairTimeout = 3 * time.Second
		o.RelayDrainTimeout = 250 * time.Millisecond
	})
	dev := env.newMockDevice()
	dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	dev.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 2)})

	// 1. Device RST aborts the session and closes the public connection; no
	//    CANCEL is echoed back.
	c1 := dialPublic(t, p)
	open1 := readOpen(t, dev, time.Second)
	data1, _ := bindForOpen(t, env, open1, 1)
	_ = data1.SetWriteDeadline(time.Now().Add(time.Second))
	if err := protocol.WriteFrame(data1, &protocol.Rst{Code: "IO_ERROR"}); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, c1, time.Second)
	waitConnClosed(t, data1, time.Second)
	_ = c1.Close()
	expectNoControlEvent(t, dev, 150*time.Millisecond)
	dev.ping()

	// 2. DATA after FIN and repeated FIN are protocol errors: RST PROTOCOL_ERROR
	//    is sent on the data connection and CANCEL PROTOCOL_ERROR on control.
	c2 := dialPublic(t, p)
	open2 := readOpen(t, dev, time.Second)
	data2, _ := bindForOpen(t, env, open2, 2)
	_ = data2.SetWriteDeadline(time.Now().Add(time.Second))
	if err := protocol.WriteFrame(data2, &protocol.Fin{}); err != nil {
		t.Fatal(err)
	}
	// Public client sees its write side closed (FIN propagated via CloseWrite).
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c2.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("public read after FIN = %v, want EOF", err)
	}
	// Second FIN is illegal after FIN.
	if err := protocol.WriteFrame(data2, &protocol.Fin{}); err != nil {
		t.Fatal(err)
	}
	// Device should receive RST PROTOCOL_ERROR (best effort) then connection close.
	_ = data2.SetReadDeadline(time.Now().Add(time.Second))
	rstSeen := false
	for {
		msg, err := protocol.ReadFrame(data2, protocol.DataServer)
		if err != nil {
			break
		}
		if rst, ok := msg.(*protocol.Rst); ok && rst.Code == "PROTOCOL_ERROR" {
			rstSeen = true
		}
	}
	if !rstSeen {
		t.Fatal("expected RST PROTOCOL_ERROR on data connection after repeated FIN")
	}
	_ = c2.Close()
	// Control receives CANCEL PROTOCOL_ERROR.
	expectControlEventType(t, dev, 2*time.Second, func(m protocol.Message) bool {
		c, ok := m.(*protocol.Cancel)
		return ok && c.SessionID == open2.SessionID && c.Code == "PROTOCOL_ERROR"
	}, "CANCEL PROTOCOL_ERROR")
	dev.ping()
	// Drain completes.
	deadline := time.Now().Add(time.Second)
	for env.app.ActiveSessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if env.app.ActiveSessions() != 0 {
		t.Fatal("sessions not released after protocol errors")
	}
}
