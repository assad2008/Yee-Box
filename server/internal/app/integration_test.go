package app

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"yeebox/server/internal/auth"
	"yeebox/server/internal/config"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/testutil"
)

func TestFullRelayHalfClose(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	env := newTestEnv(t, spec, nil)
	target := startEchoTarget(t)

	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if !protocol.ValidHex32(ack.ControlID) || ack.HeartbeatSec != 15 || ack.DeadSec != 45 {
		t.Fatalf("bad AUTH_OK header: %+v", ack)
	}
	if ack.Limits.MaxRules != 1 || ack.Limits.MaxSessions != 4 || ack.Limits.MaxPending != 2 ||
		ack.Limits.MaxQueued != 2 || ack.Limits.QueueTimeoutMs != 500 || ack.Limits.BandwidthKbps != 0 {
		t.Fatalf("unexpected negotiated limits: %+v", ack.Limits)
	}
	if len(ack.Limits.PortRanges) != 1 || ack.Limits.PortRanges[0] != [2]int{p, p} {
		t.Fatalf("portRanges = %v", ack.Limits.PortRanges)
	}

	res := dev.mustRuleSync(1, []protocol.Rule{standardRule("lab-web", 1, p, []string{"127.0.0.0/8"}, 2)})
	item := resultByID(t, res, "lab-web")
	if item.Code != "OK" || item.BoundPort == nil || *item.BoundPort != p || item.Gen != 1 {
		t.Fatalf("rule result = %+v", item)
	}
	if snap := env.app.ListenersSnapshot(); len(snap) != 1 || snap[0].Route.Port != p || !snap[0].Started || snap[0].Route.ControlID != ack.ControlID {
		t.Fatalf("listener snapshot = %+v", snap)
	}

	// Public client connects; device receives OPEN with no target address.
	client := dialPublic(t, p)
	defer client.Close()
	open := readOpen(t, dev, time.Second)
	if open.ControlID != ack.ControlID || open.RuleID != "lab-web" || open.Gen != 1 ||
		!protocol.ValidHex32(open.SessionID) || !protocol.ValidTicket(open.Ticket) ||
		open.PeerIP != "127.0.0.1" || open.PeerPort <= 0 {
		t.Fatalf("bad OPEN: %+v", open)
	}
	if open.PeerPort != client.LocalAddr().(*net.TCPAddr).Port {
		t.Fatalf("peerPort %d != client local port %d", open.PeerPort, client.LocalAddr().(*net.TCPAddr).Port)
	}

	// Device dials data TLS + BIND, expects READY.
	done, _ := startEchoSessionForOpen(t, env, open, target)

	// Write payload, half-close write side, read full echo until EOF.
	payload := payloadBytes(128*1024 + 333)
	go func() {
		_ = client.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = client.Write(payload)
		_ = client.CloseWrite()
	}()
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("mock session error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("mock session did not finish")
	}
	// Control still alive after the session.
	dev.ping()
	// Session should be fully released.
	deadline := time.Now().Add(time.Second)
	for env.app.ActiveSessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := env.app.ActiveSessions(); n != 0 {
		t.Fatalf("active sessions = %d after normal close", n)
	}
	st := env.app.SessionStats(ack.ControlID)
	if st.Active != 0 || st.Pending != 0 || st.Queued != 0 {
		t.Fatalf("stats not zero after session: %+v", st)
	}
}

func TestACLDeniedNeverSendsOpen(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	spec.SourceCidrs = []string{"127.0.0.0/8", "203.0.113.8/32"}
	env := newTestEnv(t, spec, func(o *Options) { o.StatsInterval = 40 * time.Millisecond })
	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	// Rule only allows 203.0.113.8/32; loopback 127.0.0.1 must be rejected before OPEN.
	res := dev.mustRuleSync(1, []protocol.Rule{standardRule("lab-web", 1, p, []string{"203.0.113.8/32"}, 2)})
	if item := resultByID(t, res, "lab-web"); item.Code != "OK" {
		t.Fatalf("rule rejected: %+v", item)
	}
	client := dialPublic(t, p)
	expectPublicClosed(t, client, time.Second)
	_ = client.Close()

	expectNoControlEvent(t, dev, 200*time.Millisecond)
	dev.ping() // drains STATS into dev.stats
	st := dev.waitForStats(func(s *protocol.Stats) bool { return s.ACLDrops >= 1 && s.ControlID == ack.ControlID }, 2*time.Second)
	if st.ACLDrops < 1 || st.Active != 0 || st.Pending != 0 || st.Queued != 0 {
		t.Fatalf("unexpected stats after ACL drop: %+v", st)
	}
	dev.ping()
}

func TestRulePerRuleFailures(t *testing.T) {
	// 5 authorized ports:
	// p1 OK, p2 externally occupied -> PORT_IN_USE,
	// p3 empty allowedSources -> ACL_DENIED,
	// p4 allowed source not subset of device sourceCidrs -> ACL_DENIED,
	// plus quota rule on p5 (maxSessions > negotiated) -> QUOTA_EXCEEDED,
	// plus unauthorized port -> PORT_DENIED.
	// 6 authorized ports are needed because the PORT_DENIED rule counts toward
	// the snapshot rule limit; one extra free port is unauthorized.
	all := freePorts(t, 7)
	ports := all[:6]
	p1, p2, p3, p4, p5 := ports[0], ports[1], ports[2], ports[3], ports[4]
	unauthorizedPort := all[6]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 6
	spec.MaxSessions = 2
	spec.MaxPending = 2
	spec.MaxQueued = 2
	spec.SourceCidrs = []string{"127.0.0.0/8"}
	env := newTestEnv(t, spec, nil)

	// Occupy p2 with an external listener to provoke a real bind conflict.
	ext, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", p2))
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer ext.Close()

	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if ack.Limits.MaxSessions != 2 {
		t.Fatalf("negotiated maxSessions = %d", ack.Limits.MaxSessions)
	}
	// Device sourceCidrs only 127.0.0.0/8; allowedSources 203.0.113.8/32 must be rejected.
	rules := []protocol.Rule{
		standardRule("ok-rule", 1, p1, []string{"127.0.0.0/8"}, 2),
		standardRule("busy-rule", 1, p2, []string{"127.0.0.0/8"}, 1),
		standardRule("acl-empty", 1, p3, []string{}, 1),
		standardRule("acl-not-subset", 1, p4, []string{"203.0.113.8/32"}, 1),
		standardRule("quota-rule", 1, p5, []string{"127.0.0.0/8"}, 3),
		{ID: "denied-rule", Gen: 1, RemotePort: unauthorizedPort, AllowedSources: []string{"127.0.0.0/8"}, MaxSessions: 1, IdleTimeoutSec: 60, BandwidthKbps: 0},
	}
	res := dev.mustRuleSync(1, rules)
	if len(res.Results) != len(rules) {
		t.Fatalf("result count = %d, want %d", len(res.Results), len(rules))
	}
	want := []struct {
		id   string
		code string
	}{
		{"ok-rule", "OK"}, {"busy-rule", "PORT_IN_USE"}, {"acl-empty", "ACL_DENIED"},
		{"acl-not-subset", "ACL_DENIED"}, {"quota-rule", "QUOTA_EXCEEDED"}, {"denied-rule", "PORT_DENIED"},
	}
	for i, w := range want {
		got := res.Results[i]
		if got.ID != w.id || got.Code != w.code || got.Gen != 1 {
			t.Errorf("result[%d] = %+v, want id=%s code=%s", i, got, w.id, w.code)
		}
		if w.code == "OK" {
			if got.BoundPort == nil || *got.BoundPort != p1 {
				t.Errorf("OK result boundPort = %v, want %d", got.BoundPort, p1)
			}
		} else if got.BoundPort != nil {
			t.Errorf("failed result %s boundPort = %d, want null", w.id, *got.BoundPort)
		}
	}
	snap := env.app.ListenersSnapshot()
	if len(snap) != 1 || snap[0].Route.Port != p1 {
		t.Fatalf("only ok-rule should have a listener: %+v", snap)
	}
	// Control must remain online after per-rule failures.
	dev.ping()
	// The OK rule works end to end.
	open := func() *protocol.Open {
		c := dialPublic(t, p1)
		defer c.Close()
		return readOpen(t, dev, time.Second)
	}
	o := open()
	dev.close()
	if o.RuleID != "ok-rule" {
		t.Fatalf("unexpected OPEN rule %q", o.RuleID)
	}
}

func TestDeviceBusyProbeAndAuthFailures(t *testing.T) {
	ports := freePorts(t, 1)
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	spec.MaxSessions = 4
	spec.MaxPending = 2
	env := newTestEnv(t, spec, nil)
	dev1 := env.newMockDevice()
	ack := dev1.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	controlID := ack.ControlID

	// Duplicate AUTH while online -> ERROR DEVICE_BUSY retryable=true.
	dev2 := env.newMockDevice()
	msg := dev2.authenticate("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	em, ok := msg.(*protocol.ErrorMsg)
	if !ok || em.Code != "DEVICE_BUSY" || !em.Retryable {
		t.Fatalf("expected DEVICE_BUSY retryable, got %#v", msg)
	}
	// dev1 must still be healthy and unchanged.
	dev1.ping()
	if c := env.app.ControlByDevice("box-01"); c == nil || c.ControlID() != controlID {
		t.Fatalf("first control disturbed")
	}

	// Bad token AUTH -> AUTH_FAILED retryable=false.
	devBad := env.newMockDevice()
	otherToken, _, _ := genToken()
	msg = devBad.authenticate("box-01", otherToken, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if em, ok := msg.(*protocol.ErrorMsg); !ok || em.Code != "AUTH_FAILED" || em.Retryable {
		t.Fatalf("expected AUTH_FAILED, got %#v", msg)
	}
	// Unknown device id -> AUTH_FAILED.
	devUnknown := env.newMockDevice()
	msg = devUnknown.authenticate("box-99", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if em, ok := msg.(*protocol.ErrorMsg); !ok || em.Code != "AUTH_FAILED" || em.Retryable {
		t.Fatalf("expected AUTH_FAILED for unknown device, got %#v", msg)
	}

	// PROBE with wrong token fails and does not disturb control.
	probeBad := env.newMockDevice()
	req := probeBad.reqID()
	if err := probeBad.write(&protocol.Probe{ReqID: req, DeviceID: "box-01", DeviceToken: otherToken, Firmware: "2.0.0", Capacity: protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2}}); err != nil {
		t.Fatal(err)
	}
	msg, err := probeBad.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if em, ok := msg.(*protocol.ErrorMsg); !ok || em.Code != "AUTH_FAILED" || em.ReqID != req {
		t.Fatalf("expected PROBE AUTH_FAILED, got %#v", msg)
	}

	// PROBE with valid token while online -> PROBE_OK, then close; control undisturbed.
	probeGood := env.newMockDevice()
	req2 := probeGood.reqID()
	if err := probeGood.write(&protocol.Probe{ReqID: req2, DeviceID: "box-01", DeviceToken: env.token, Firmware: "2.0.0", Capacity: protocol.Capacity{MaxRules: 32, MaxSessions: 2, MaxPending: 1}}); err != nil {
		t.Fatal(err)
	}
	msg, err = probeGood.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pok, ok := msg.(*protocol.ProbeOK)
	if !ok || pok.ReqID != req2 {
		t.Fatalf("expected PROBE_OK, got %#v", msg)
	}
	// Limits = min(device config, node, client capacity): client maxSessions 2, maxPending 1.
	if pok.Limits.MaxSessions != 2 || pok.Limits.MaxPending != 1 || pok.Limits.MaxRules != 1 {
		t.Fatalf("PROBE_OK limits = %+v", pok.Limits)
	}
	// PROBE connection closes after PROBE_OK.
	_ = probeGood.conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := protocol.ReadFrame(probeGood.conn, protocol.ControlServer); !errors.Is(err, io.EOF) {
		t.Fatalf("PROBE connection not closed: %v", err)
	}
	dev1.ping()
	if c := env.app.ControlByDevice("box-01"); c == nil || c.ControlID() != controlID {
		t.Fatalf("PROBE disturbed online control")
	}
}

func genToken() (string, string, error) {
	return auth.GenerateToken()
}

func TestRuleSyncIdempotencyAndFatalErrors(t *testing.T) {
	ports := freePorts(t, 2)
	p1, p2 := ports[0], ports[1]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 2
	env := newTestEnv(t, spec, nil)
	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})

	// Snapshot rev=1 via explicit raw body so retransmission is byte-identical.
	raw1 := []byte(fmt.Sprintf(`{"rev":1,"rules":[{"id":"r1","gen":1,"remotePort":%d,"allowedSources":["127.0.0.0/8"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}]}`, p1))
	if err := dev.writeRaw(protocol.TypeRuleSync, 10, raw1); err != nil {
		t.Fatal(err)
	}
	msg, err := dev.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res1, ok := msg.(*protocol.RuleResult)
	if !ok || res1.ReqID != 10 || res1.Rev != 1 || len(res1.Results) != 1 || res1.Results[0].Code != "OK" {
		t.Fatalf("unexpected first RULE_RESULT: %#v", msg)
	}
	// Identical retransmission (same rev, same requestId, same raw body) -> cached result, no re-execution.
	rawWrite := func(reqID uint32, body []byte) {
		if err := dev.writeRaw(protocol.TypeRuleSync, reqID, body); err != nil {
			t.Fatal(err)
		}
	}
	rawWrite(10, raw1)
	msg, err = dev.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res2, ok := msg.(*protocol.RuleResult)
	if !ok || res2.ReqID != 10 || res2.Rev != 1 || len(res2.Results) != 1 ||
		res2.Results[0].Code != "OK" || res2.Results[0].BoundPort == nil || *res2.Results[0].BoundPort != p1 {
		t.Fatalf("retransmission result mismatch: %#v", msg)
	}
	if snap := env.app.ListenersSnapshot(); len(snap) != 1 || snap[0].Route.Port != p1 {
		t.Fatalf("retransmission changed listeners: %+v", snap)
	}
	// Same rev with different requestId -> BAD_SNAPSHOT, close control and listeners.
	rawWrite(11, raw1)
	dev.expectClosedAfterError("BAD_SNAPSHOT")
	waitNoControl(t, env, "box-01")
	if snap := env.app.ListenersSnapshot(); len(snap) != 0 {
		t.Fatalf("listeners not revoked after BAD_SNAPSHOT: %+v", snap)
	}

	// Same rev with different body -> BAD_SNAPSHOT.
	devB := env.newMockDevice()
	devB.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	rawWriteB := func(reqID uint32, body string) {
		if err := devB.writeRaw(protocol.TypeRuleSync, reqID, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	rawWriteB(10, string(raw1))
	if msg, err := devB.nextEvent(2 * time.Second); err != nil {
		t.Fatal(err)
	} else if _, ok := msg.(*protocol.RuleResult); !ok {
		t.Fatalf("expected RULE_RESULT, got %#v", msg)
	}
	rawWriteB(10, fmt.Sprintf(`{"rev":1,"rules":[{"id":"r1","gen":1,"remotePort":%d,"allowedSources":["127.0.0.0/8"],"maxSessions":1,"idleTimeoutSec":60,"bandwidthKbps":0}]}`, p1))
	devB.expectClosedAfterError("BAD_SNAPSHOT")
	waitNoControl(t, env, "box-01")

	// Lower rev -> BAD_SNAPSHOT.
	devC := env.newMockDevice()
	devC.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if res := devC.mustRuleSync(2, []protocol.Rule{standardRule("r1", 2, p1, nil, 1)}); res.Rev != 2 {
		t.Fatal("rev 2 failed")
	}
	devC.write(&protocol.RuleSync{ReqID: devC.reqID(), Rev: 1, Rules: []protocol.Rule{standardRule("r1", 2, p1, nil, 1)}})
	devC.expectClosedAfterError("BAD_SNAPSHOT")
	waitNoControl(t, env, "box-01")

	// Illegal gen: new rule with gen != rev, and changed fields with old gen.
	devD := env.newMockDevice()
	devD.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if res := devD.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p1, nil, 1)}); res.Rev != 1 {
		t.Fatal("rev1 failed")
	}
	// rev2 adds new rule r2 with gen=1 (must be gen=2).
	devD.write(&protocol.RuleSync{ReqID: devD.reqID(), Rev: 2, Rules: []protocol.Rule{
		standardRule("r1", 1, p1, nil, 1),
		standardRule("r2", 1, p2, nil, 1),
	}})
	devD.expectClosedAfterError("BAD_SNAPSHOT")
	waitNoControl(t, env, "box-01")

	// Changed forwarding fields of an existing rule must use gen == rev.
	devE := env.newMockDevice()
	devE.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	devE.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p1, nil, 1)})
	devE.write(&protocol.RuleSync{ReqID: devE.reqID(), Rev: 2, Rules: []protocol.Rule{standardRule("r1", 1, p1, nil, 2)}})
	devE.expectClosedAfterError("BAD_SNAPSHOT")
	waitNoControl(t, env, "box-01")

	// Duplicate ids and duplicate ports -> BAD_SNAPSHOT.
	for _, rules := range [][]protocol.Rule{
		{standardRule("dup", 1, p1, nil, 1), standardRule("dup", 1, p2, nil, 1)},
		{standardRule("a", 1, p1, nil, 1), standardRule("b", 1, p1, nil, 1)},
	} {
		d := env.newMockDevice()
		d.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
		d.write(&protocol.RuleSync{ReqID: d.reqID(), Rev: 1, Rules: rules})
		d.expectClosedAfterError("BAD_SNAPSHOT")
		waitNoControl(t, env, "box-01")
	}
	// Empty rules snapshot is valid and revokes listeners.
	devF := env.newMockDevice()
	devF.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	devF.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p1, nil, 1)})
	resEmpty := devF.mustRuleSync(2, []protocol.Rule{})
	if len(resEmpty.Results) != 0 || resEmpty.Rev != 2 {
		t.Fatalf("empty snapshot result = %+v", resEmpty)
	}
	if len(env.app.ListenersSnapshot()) != 0 {
		t.Fatalf("listeners remain after empty snapshot")
	}
	devF.ping()
	_ = ack
}

func TestRuleLimitExceeded(t *testing.T) {
	ports := freePorts(t, 2)
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1 // negotiated maxRules = 1
	env := newTestEnv(t, spec, nil)
	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if ack.Limits.MaxRules != 1 {
		t.Fatalf("maxRules = %d", ack.Limits.MaxRules)
	}
	dev.write(&protocol.RuleSync{ReqID: dev.reqID(), Rev: 1, Rules: []protocol.Rule{
		standardRule("r1", 1, ports[0], nil, 1),
		standardRule("r2", 1, ports[1], nil, 1),
	}})
	dev.expectClosedAfterError("RULE_LIMIT")
	waitNoControl(t, env, "box-01")
	if len(env.app.ListenersSnapshot()) != 0 {
		t.Fatal("listeners created despite RULE_LIMIT")
	}
}

func waitNoControl(t *testing.T, env *testEnv, deviceID string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if env.app.ControlByDevice(deviceID) == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("control for %s was not removed", deviceID)
}

func TestConcurrentEchoSessions(t *testing.T) {
	ports := freePorts(t, 2)
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 2
	spec.MaxSessions = 4
	spec.MaxPending = 2
	env := newTestEnv(t, spec, func(o *Options) { o.PairTimeout = 8 * time.Second; o.RelayWriteTimeout = 4 * time.Second })
	target := startEchoTarget(t)
	dev := env.newMockDevice()
	dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	res := dev.mustRuleSync(1, []protocol.Rule{
		standardRule("r1", 1, ports[0], nil, 2),
		standardRule("r2", 1, ports[1], nil, 2),
	})
	if resultByID(t, res, "r1").Code != "OK" || resultByID(t, res, "r2").Code != "OK" {
		t.Fatalf("rules rejected: %+v", res)
	}

	// Mock device control loop runs in background: handles OPEN by spawning echo sessions.
	var wg sync.WaitGroup
	type sess struct {
		client *net.TCPConn
		port   int
	}
	const total = 4
	sessions := make(chan sess, total)
	errCh := make(chan error, total)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			msg, err := dev.nextEvent(200 * time.Millisecond)
			if err != nil {
				if errors.Is(err, errMockTimeout) {
					continue
				}
				return
			}
			if open, ok := msg.(*protocol.Open); ok {
				dataConn := env.dialData()
				bmsg, berr := bindData(t, dataConn, &protocol.Bind{
					ReqID: 1, ControlID: open.ControlID, RuleID: open.RuleID, Gen: open.Gen,
					SessionID: open.SessionID, Ticket: open.Ticket,
				})
				if berr != nil {
					errCh <- berr
					return
				}
				if _, ok := bmsg.(*protocol.Ready); !ok {
					errCh <- fmt.Errorf("expected READY, got %#v", bmsg)
					return
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					d := make(chan error, 1)
					serveMockEchoSession(t, dataConn, target, d)
					if e := <-d; e != nil {
						errCh <- e
					}
				}()
			}
		}
	}()

	// Launch 4 public clients across both rules.
	for i := 0; i < total; i++ {
		port := ports[i%2]
		c := dialPublic(t, port)
		sessions <- sess{client: c, port: port}
	}
	close(sessions)
	// Each client writes, half-closes and reads an echo; device handles OPENs concurrently.
	var clientWG sync.WaitGroup
	for s := range sessions {
		s := s
		clientWG.Add(1)
		go func() {
			defer clientWG.Done()
			payload := payloadBytes(8*1024 + s.port%97)
			_ = s.client.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := s.client.Write(payload); err != nil {
				errCh <- err
				return
			}
			_ = s.client.CloseWrite()
			got, err := io.ReadAll(s.client)
			if err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- fmt.Errorf("echo mismatch on port %d: %d vs %d", s.port, len(got), len(payload))
				return
			}
			_ = s.client.Close()
		}()
	}
	clientWG.Wait()
	close(stop)
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatalf("session error: %v", err)
	default:
	}
}

func TestSecondDeviceIsolationAndPortConflict(t *testing.T) {
	// Two devices; same port authorized on both; only first can bind, second gets PORT_IN_USE.
	ports := freePorts(t, 1)
	p := ports[0]
	dir := t.TempDir()
	// Build config manually with two devices.
	cert, err := writeCertForTest(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	tokenA, hashA, _ := realToken(t)
	tokenB, hashB, _ := realToken(t)
	cfgMap := map[string]any{
		"listen": "127.0.0.1:7443", "publicBind": "127.0.0.1",
		"certFile": cert.CertFile, "keyFile": cert.KeyFile,
		"reservedPorts": []any{22, 80, 443, 7443},
		"maxSessions":   8, "maxPending": 4, "maxQueued": 4, "queueTimeoutMs": 500,
		"devices": []any{
			map[string]any{"id": "box-a", "enabled": true, "tokenHashes": []any{hashA}, "portRanges": []any{[]any{p, p}}, "sourceCidrs": []any{"127.0.0.0/8"}, "maxRules": 1, "maxSessions": 2, "maxPending": 1, "maxQueued": 1, "bandwidthKbps": 0},
			map[string]any{"id": "box-b", "enabled": true, "tokenHashes": []any{hashB}, "portRanges": []any{[]any{p, p}}, "sourceCidrs": []any{"127.0.0.0/8"}, "maxRules": 1, "maxSessions": 2, "maxPending": 1, "maxQueued": 1, "bandwidthKbps": 0},
		},
	}
	path := dir + "/config.json"
	writeJSONConfig(t, path, cfgMap)
	lb := &lockedBuffer{}
	opts := defaultTestOptions()
	opts.Logger = newTestLogger(lb)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	env := &testEnv{t: t, dir: dir, cfgPath: path, cert: cert, app: a, logBuf: lb}
	t.Cleanup(a.Shutdown)
	_ = env

	devA := env.newMockDevice()
	devA.authOK("box-a", tokenA, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	resA := devA.mustRuleSync(1, []protocol.Rule{standardRule("rule-a", 1, p, nil, 1)})
	if resultByID(t, resA, "rule-a").Code != "OK" {
		t.Fatalf("box-a rule failed: %+v", resA)
	}
	devB := env.newMockDevice()
	devB.authOK("box-b", tokenB, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	resB := devB.mustRuleSync(1, []protocol.Rule{standardRule("rule-b", 1, p, nil, 1)})
	r := resultByID(t, resB, "rule-b")
	if r.Code != "PORT_IN_USE" || r.BoundPort != nil {
		t.Fatalf("box-b expected PORT_IN_USE, got %+v", r)
	}
	// box-a still serves; revoking box-a frees the port for box-b to retry.
	client := dialPublic(t, p)
	openA := readOpen(t, devA, time.Second)
	_ = client.Close()
	devA.write(&protocol.Cancel{SessionID: openA.SessionID, Code: "TEST"})
	<-time.After(50 * time.Millisecond)
	devA.close()
	waitNoControl(t, env, "box-a")
	// box-b retries with new gen=2 and now binds.
	resB2 := devB.mustRuleSync(2, []protocol.Rule{standardRule("rule-b", 2, p, nil, 1)})
	if r := resultByID(t, resB2, "rule-b"); r.Code != "OK" || r.BoundPort == nil || *r.BoundPort != p {
		t.Fatalf("box-b retry failed: %+v", r)
	}
	devB.ping()
}

// helpers used by TestSecondDeviceIsolationAndPortConflict
func writeCertForTest(t *testing.T, dir string) (*testutil.CertResult, error) {
	return testutil.WriteSelfSignedCert(dir)
}

func realToken(t *testing.T) (string, string, error) {
	raw, hash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	return raw, hash, nil
}

func newTestLogger(lb *lockedBuffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(lb, &slog.HandlerOptions{Level: slog.LevelInfo}))
}
