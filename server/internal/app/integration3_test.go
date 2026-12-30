package app

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"yeebox/server/internal/auth"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/testutil"
)

func TestReloadTokenRotationPolicyAndCert(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	spec.MaxSessions = 4
	spec.MaxPending = 2
	spec.MaxQueued = 2
	env := newTestEnv(t, spec, nil)
	token2, hash2, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	token1, hash1 := env.token, env.tokenHash

	// 1. Online control with token1 + rule listener.
	dev1 := env.newMockDevice()
	ack1 := dev1.authOK("box-01", token1, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	cid1 := ack1.ControlID
	res := dev1.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 1)})
	if resultByID(t, res, "r1").Code != "OK" {
		t.Fatalf("rule failed: %+v", res)
	}
	dev1.ping()

	// 2. Add an unused backup token hash: reload must keep the control online.
	writeJSONConfig(t, env.cfgPath, spec.toMap(env.cert, []string{hash1, hash2}))
	if err := env.app.Reload(env.cfgPath); err != nil {
		t.Fatalf("reload add backup hash: %v", err)
	}
	dev1.ping()
	if c := env.app.ControlByDevice("box-01"); c == nil || c.ControlID() != cid1 {
		t.Fatal("adding backup hash interrupted online control")
	}
	if snap := env.app.ListenersSnapshot(); len(snap) != 1 || !snap[0].Started {
		t.Fatalf("listener disturbed by backup hash reload: %+v", snap)
	}
	if !strings.Contains(env.logBuf.String(), "event=reload_ok") || !strings.Contains(env.logBuf.String(), "revokedDevices=0") {
		t.Fatalf("reload_ok not logged properly: %s", env.logBuf.String())
	}

	// 3. Device saves token2 and reconnects using the second hash.
	dev1.close()
	waitNoControl(t, env, "box-01")
	waitListenersEmpty(t, env)
	dev2 := env.newMockDevice()
	ack2 := dev2.authOK("box-01", token2, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	res = dev2.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 1)})
	if resultByID(t, res, "r1").Code != "OK" {
		t.Fatalf("rule after reconnect failed: %+v", res)
	}
	dev2.ping()
	_ = ack2

	// 4. Remove the hash currently authenticating dev2: control and listener are revoked.
	writeJSONConfig(t, env.cfgPath, spec.toMap(env.cert, []string{hash1}))
	if err := env.app.Reload(env.cfgPath); err != nil {
		t.Fatalf("reload revoke current hash: %v", err)
	}
	waitConnClosed(t, dev2.conn, 2*time.Second)
	waitNoControl(t, env, "box-01")
	waitListenersEmpty(t, env)
	if !strings.Contains(env.logBuf.String(), "AUTH_REVOKED") {
		t.Fatalf("AUTH_REVOKED not logged: %s", env.logBuf.String())
	}
	// Old token (hash1) works again; revoked token2 fails.
	devOld := env.newMockDevice()
	if m := devOld.authenticate("box-01", token2, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2}); !isAuthFailed(m) {
		t.Fatalf("revoked token2 accepted: %#v", m)
	}
	dev3 := env.newMockDevice()
	dev3.authOK("box-01", token1, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	res = dev3.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 1)})
	if resultByID(t, res, "r1").Code != "OK" {
		t.Fatalf("rule with token1 failed: %+v", res)
	}
	dev3.ping()

	// 5. Changing device policy limits revokes the control generation and listeners.
	spec2 := spec
	spec2.MaxSessions = 2
	writeJSONConfig(t, env.cfgPath, spec2.toMap(env.cert, []string{hash1}))
	if err := env.app.Reload(env.cfgPath); err != nil {
		t.Fatalf("reload policy change: %v", err)
	}
	waitConnClosed(t, dev3.conn, 2*time.Second)
	waitNoControl(t, env, "box-01")
	waitListenersEmpty(t, env)
	// Reconnect gets the new negotiated limit.
	dev4 := env.newMockDevice()
	ack4 := dev4.authOK("box-01", token1, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if ack4.Limits.MaxSessions != 2 {
		t.Fatalf("reconnected limits = %+v, want maxSessions 2", ack4.Limits)
	}
	dev4.close()
	waitNoControl(t, env, "box-01")
	waitListenersEmpty(t, env)

	// 6. Disabling the device revokes an online control and rejects AUTH.
	dev5 := env.newMockDevice()
	dev5.authOK("box-01", token1, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	spec3 := spec2
	disabled := false
	spec3.Enabled = &disabled
	writeJSONConfig(t, env.cfgPath, spec3.toMap(env.cert, []string{hash1}))
	if err := env.app.Reload(env.cfgPath); err != nil {
		t.Fatalf("reload disable: %v", err)
	}
	waitConnClosed(t, dev5.conn, 2*time.Second)
	waitNoControl(t, env, "box-01")
	dev6 := env.newMockDevice()
	if m := dev6.authenticate("box-01", token1, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2}); !isAuthFailed(m) {
		t.Fatalf("disabled device accepted AUTH: %#v", m)
	}

	// 7. Re-enable with original policy, then cert-only reload keeps control alive.
	writeJSONConfig(t, env.cfgPath, spec.toMap(env.cert, []string{hash1}))
	if err := env.app.Reload(env.cfgPath); err != nil {
		t.Fatalf("reload re-enable: %v", err)
	}
	dev7 := env.newMockDevice()
	ack7 := dev7.authOK("box-01", token1, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	cid7 := ack7.ControlID
	res = dev7.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 1)})
	if resultByID(t, res, "r1").Code != "OK" {
		t.Fatalf("rule failed before cert reload: %+v", res)
	}
	if got := dev7.conn.ConnectionState().PeerCertificates[0].SerialNumber; got.Cmp(env.cert.Cert.SerialNumber) != 0 {
		t.Fatalf("initial cert serial mismatch")
	}
	cert2, err := testutil.WriteSelfSignedCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	writeJSONConfig(t, env.cfgPath, spec.toMap(cert2, []string{hash1}))
	if err := env.app.Reload(env.cfgPath); err != nil {
		t.Fatalf("cert-only reload: %v", err)
	}
	// Existing control remains online and its listener keeps working.
	dev7.ping()
	if c := env.app.ControlByDevice("box-01"); c == nil || c.ControlID() != cid7 {
		t.Fatal("cert-only reload disturbed control")
	}
	if snap := env.app.ListenersSnapshot(); len(snap) != 1 || !snap[0].Started {
		t.Fatalf("cert-only reload disturbed listener: %+v", snap)
	}
	// New TLS handshake sees the new certificate.
	newConn := env.newMockDevice()
	if got := newConn.conn.ConnectionState().PeerCertificates[0].SerialNumber; got.Cmp(cert2.Cert.SerialNumber) != 0 {
		t.Fatalf("new handshake did not use reloaded certificate")
	}
	newConn.close()

	// 8. Bad candidate config keeps the old config active and logs reload_failed.
	badSpec := spec
	badSpec.TokenHashes = []string{"<not-a-valid-hash>"}
	writeJSONConfig(t, env.cfgPath, badSpec.toMap(cert2, []string{"<not-a-valid-hash>"}))
	if err := env.app.Reload(env.cfgPath); err == nil {
		t.Fatal("invalid config reload succeeded")
	}
	if !strings.Contains(env.logBuf.String(), "event=reload_failed") {
		t.Fatalf("reload_failed not logged")
	}
	dev7.ping()
	if env.app.CurrentConfig().Certificate.Leaf.SerialNumber.Cmp(cert2.Cert.SerialNumber) != 0 {
		t.Fatal("failed reload replaced certificate")
	}
	// Missing certificate file candidate also fails cleanly.
	badSpec2 := spec
	badSpec2.CertFile = "Z:/definitely/missing.pem"
	writeJSONConfig(t, env.cfgPath, badSpec2.toMap(cert2, []string{hash1}))
	badSpec2Map := spec.toMap(cert2, []string{hash1})
	badSpec2Map["certFile"] = badSpec2.CertFile
	writeJSONConfig(t, env.cfgPath, badSpec2Map)
	if err := env.app.Reload(env.cfgPath); err == nil {
		t.Fatal("missing certificate reload succeeded")
	}
	dev7.ping()

	// 9. Listen address change is rejected as restart-required.
	listenSpec := spec
	listenSpec.Listen = "127.0.0.1:7444"
	writeJSONConfig(t, env.cfgPath, listenSpec.toMap(cert2, []string{hash1}))
	err = env.app.Reload(env.cfgPath)
	if err == nil || !strings.Contains(err.Error(), "restart required") {
		t.Fatalf("listen change reload error = %v", err)
	}
	dev7.ping()
	if env.app.CurrentConfig().ListenAddr.String() != "127.0.0.1:7443" {
		t.Fatalf("listen address changed despite rejection")
	}
	// Existing listener still accepts after failed reloads.
	c := dialPublic(t, p)
	open := readOpen(t, dev7, time.Second)
	_ = c.Close()
	dev7.write(&protocol.Cancel{SessionID: open.SessionID, Code: "TEST"})
	dev7.ping()
}

func isAuthFailed(m protocol.Message) bool {
	em, ok := m.(*protocol.ErrorMsg)
	return ok && em.Code == "AUTH_FAILED" && !em.Retryable
}

func waitListenersEmpty(t *testing.T, env *testEnv) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(env.app.ListenersSnapshot()) == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("listeners not revoked: %+v", env.app.ListenersSnapshot())
}

func TestReloadNodeQuotaLowering(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	spec.MaxSessions = 1
	spec.MaxPending = 1
	spec.MaxQueued = 1
	spec.NodeMaxSessions = 4
	spec.NodeMaxPending = 2
	spec.NodeMaxQueued = 2
	spec.QueueTimeoutMs = 500
	env := newTestEnv(t, spec, func(o *Options) {
		o.PairTimeout = 3 * time.Second
		o.StatsInterval = 50 * time.Millisecond
	})
	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	res := dev.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 1)})
	if resultByID(t, res, "r1").Code != "OK" {
		t.Fatalf("rule failed: %+v", res)
	}
	// Existing active paired session.
	c1 := dialPublic(t, p)
	open1 := readOpen(t, dev, time.Second)
	data1, _ := bindForOpen(t, env, open1, 1)
	// Lower node quotas: device policy is unchanged so the control stays online.
	spec2 := spec
	spec2.NodeMaxSessions = 1
	spec2.NodeMaxPending = 1
	spec2.NodeMaxQueued = 0
	writeJSONConfig(t, env.cfgPath, spec2.toMap(env.cert, []string{env.tokenHash}))
	if err := env.app.Reload(env.cfgPath); err != nil {
		t.Fatalf("reload node quota: %v", err)
	}
	if c := env.app.ControlByDevice("box-01"); c == nil || c.ControlID() != ack.ControlID {
		t.Fatal("node quota reload revoked control")
	}
	// Existing session keeps running (sockets stay open and relay).
	// New admission is rejected immediately without OPEN (node limits reached;
	// queueing disabled by maxQueued 0).
	c2 := dialPublic(t, p)
	expectPublicClosed(t, c2, time.Second)
	_ = c2.Close()
	expectNoControlEvent(t, dev, 150*time.Millisecond)
	// Existing session still open.
	_ = c1.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := c1.Read(buf); err == nil {
		t.Fatal("unexpected data")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("existing session was closed by reload: %v", err)
	}
	_ = c1.SetReadDeadline(time.Time{})
	dev.ping()
	st := dev.waitForStats(func(s *protocol.Stats) bool { return s.QuotaDrops >= 1 }, 2*time.Second)
	if st.Active != 1 || st.Pending != 0 {
		t.Fatalf("stats after quota lowering = %+v", st)
	}
	// End the existing session; a new connection is admitted again.
	if err := dev.write(&protocol.Cancel{SessionID: open1.SessionID, Code: "USER_CANCEL"}); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, c1, time.Second)
	waitConnClosed(t, data1, time.Second)
	_ = c1.Close()
	c3 := dialPublic(t, p)
	open3 := readOpen(t, dev, 2*time.Second)
	if open3.RuleID != "r1" {
		t.Fatalf("unexpected OPEN after freeing quota: %+v", open3)
	}
	_ = c3.Close()
	dev.write(&protocol.Cancel{SessionID: open3.SessionID, Code: "TEST"})
	dev.ping()
}

func TestShutdownGracefulDrain(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	spec.MaxSessions = 2
	spec.MaxPending = 2
	spec.MaxQueued = 1
	spec.QueueTimeoutMs = 200
	env := newTestEnv(t, spec, func(o *Options) {
		o.PairTimeout = 2 * time.Second
		o.DrainTimeout = 4 * time.Second
		o.RelayWriteTimeout = 2 * time.Second
		o.StatsInterval = 200 * time.Millisecond
	})
	target := startEchoTarget(t)
	dev := env.newMockDevice()
	ack := dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	res := dev.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 2)})
	if resultByID(t, res, "r1").Code != "OK" {
		t.Fatalf("rule failed: %+v", res)
	}
	// Active paired session c1 (echo target).
	c1 := dialPublic(t, p)
	open1 := readOpen(t, dev, time.Second)
	done1, _ := startEchoSessionForOpen(t, env, open1, target)
	// Verify active relay before shutdown.
	if _, err := c1.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c1, echo); err != nil || string(echo) != "ping" {
		t.Fatalf("pre-shutdown echo: %q %v", echo, err)
	}
	_ = c1.SetReadDeadline(time.Time{})
	// Pending (unbound) session c2 must be cancelled at shutdown.
	c2 := dialPublic(t, p)
	open2 := readOpen(t, dev, time.Second)

	start := time.Now()
	shutdownDone := make(chan struct{})
	go func() {
		env.app.Shutdown()
		close(shutdownDone)
	}()
	// Wait until listeners are closed.
	deadline := time.Now().Add(2 * time.Second)
	for len(env.app.ListenersSnapshot()) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("listeners not closed at shutdown")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Pending session closed and CANCEL SHUTTING_DOWN delivered while control stays alive.
	waitConnClosed(t, c2, time.Second)
	_ = c2.Close()
	expectControlEventType(t, dev, time.Second, func(m protocol.Message) bool {
		c, ok := m.(*protocol.Cancel)
		return ok && c.SessionID == open2.SessionID && c.Code == "SHUTTING_DOWN"
	}, "CANCEL SHUTTING_DOWN")
	// Control heartbeat/PONG stays responsive during drain.
	dev.ping()
	// Active session keeps relaying during drain, new public connections refused.
	if _, err := c1.Write([]byte("drain")); err != nil {
		t.Fatal(err)
	}
	echo2 := make([]byte, 5)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c1, echo2); err != nil || string(echo2) != "drain" {
		t.Fatalf("during-drain echo: %q %v", echo2, err)
	}
	_ = c1.SetReadDeadline(time.Time{})
	if c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p), 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("business listener accepted during shutdown")
	}
	if c, err := net.DialTimeout("tcp4", env.accessAddr(), 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("access listener accepted during shutdown")
	}
	// Finish active session naturally: half-close, read EOF.
	_ = c1.CloseWrite()
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadAll(c1); err != nil {
		t.Fatalf("read until EOF: %v", err)
	}
	_ = c1.Close()
	select {
	case err := <-done1:
		if err != nil {
			t.Fatalf("echo session error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("echo session did not finish during drain")
	}
	select {
	case <-shutdownDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown did not complete after active session drained")
	}
	if elapsed := time.Since(start); elapsed > 3500*time.Millisecond {
		t.Fatalf("Shutdown took too long after natural drain: %v", elapsed)
	}
	// Control connection is closed when shutdown completes.
	waitConnClosed(t, dev.conn, time.Second)
	_ = ack
}

func TestShutdownForceClosesAfterDrainTimeout(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	env := newTestEnv(t, spec, func(o *Options) {
		o.DrainTimeout = 250 * time.Millisecond
		o.PairTimeout = 3 * time.Second
	})
	dev := env.newMockDevice()
	dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	dev.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 2)})
	c1 := dialPublic(t, p)
	open1 := readOpen(t, dev, time.Second)
	data1, _ := bindForOpen(t, env, open1, 1)
	start := time.Now()
	env.app.Shutdown()
	elapsed := time.Since(start)
	if elapsed < 200*time.Millisecond {
		t.Fatalf("shutdown did not wait for drain timeout: %v", elapsed)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("shutdown took too long: %v", elapsed)
	}
	waitConnClosed(t, c1, time.Second)
	waitConnClosed(t, data1, time.Second)
	waitConnClosed(t, dev.conn, time.Second)
	_ = c1.Close()
}

func TestStaleControlReplacement(t *testing.T) {
	ports := freePorts(t, 1)
	p := ports[0]
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	env := newTestEnv(t, spec, func(o *Options) {
		o.PauseAfter = 80 * time.Millisecond
		o.DeadAfter = 150 * time.Millisecond
		// Disable the watchdog so replacement is exercised at AUTH time.
		o.WatchdogInterval = 10 * time.Minute
		o.PairTimeout = 3 * time.Second
	})
	dev1 := env.newMockDevice()
	ack1 := dev1.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	res := dev1.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 1)})
	if resultByID(t, res, "r1").Code != "OK" {
		t.Fatalf("rule failed: %+v", res)
	}
	// Let the first control go stale (no PING) without the watchdog closing it.
	time.Sleep(230 * time.Millisecond)
	dev2 := env.newMockDevice()
	ack2 := dev2.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	if ack2.ControlID == ack1.ControlID {
		t.Fatal("stale control was not replaced by a new generation")
	}
	// Old generation connection is closed and its cleanup must not remove the new control.
	waitConnClosed(t, dev1.conn, 2*time.Second)
	time.Sleep(50 * time.Millisecond)
	cur := env.app.ControlByDevice("box-01")
	if cur == nil || cur.ControlID() != ack2.ControlID {
		t.Fatalf("old cleanup removed new control: %+v", cur)
	}
	// Old listeners were revoked; new control can bind the rule again.
	waitListenersEmpty(t, env)
	res2 := dev2.mustRuleSync(1, []protocol.Rule{standardRule("r1", 1, p, nil, 1)})
	if resultByID(t, res2, "r1").Code != "OK" {
		t.Fatalf("new generation rule failed: %+v", res2)
	}
	dev2.ping()
}

func TestHandshakeSlotsFirstFrameAndAuthLimiter(t *testing.T) {
	ports := freePorts(t, 1)
	spec := defaultSpec()
	spec.PortRanges = singlePortRanges(ports)
	spec.MaxRules = 1
	env := newTestEnv(t, spec, func(o *Options) {
		o.HandshakeTimeout = 3 * time.Second
		o.FirstFrameTimeout = 150 * time.Millisecond
		o.HandshakeSlots = 2
		o.PerIPHandshakeSlots = 2
		o.AuthErrorTimeout = 300 * time.Millisecond
		o.DeadAfter = 60 * time.Second
		o.PauseAfter = 40 * time.Second
	})
	addr := env.accessAddr()

	// Occupy both global handshake slots with raw TCP connections (no TLS ClientHello).
	var raw1, raw2 net.Conn
	var err error
	raw1, err = net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err = net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw1.Close()
	defer raw2.Close()
	deadline := time.Now().Add(2 * time.Second)
	for env.app.DeviceHandshakeSlotsInUse() != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("handshake slots = %d, want 2", env.app.DeviceHandshakeSlotsInUse())
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Third connection is rejected immediately (slot budget exhausted).
	raw3, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw3.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := raw3.Read(make([]byte, 1)); err == nil {
		t.Fatal("third handshake connection was not rejected")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("third handshake connection hung instead of being closed")
	}
	_ = raw3.Close()

	// Releasing one slot lets a legitimate control connect and authenticate.
	_ = raw1.Close()
	waitSlots(t, env, 1) // raw2 still occupies one slot
	dev := env.newMockDevice()
	dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
	_ = raw2.Close()
	waitSlots(t, env, 0)

	// TLS handshake completes but no first frame within 150ms -> closed.
	noFrame, err := env.dialTLS()
	if err != nil {
		t.Fatalf("dial TLS: %v", err)
	}
	_ = noFrame.SetReadDeadline(time.Now().Add(time.Second))
	start := time.Now()
	if _, err := noFrame.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection without first frame stayed open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("first-frame timeout did not close connection")
	}
	if elapsed := time.Since(start); elapsed > 800*time.Millisecond {
		t.Fatalf("first-frame close took too long: %v", elapsed)
	}
	_ = noFrame.Close()
	waitSlots(t, env, 0)

	// Malformed first-frame JSON with valid header + non-zero requestId -> ERROR
	// PROTOCOL_ERROR then close.
	badJSON, err := env.dialTLS()
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"x":1}`)
	hdr, _ := protocol.EncodeHeader(protocol.TypeAuth, 7, len(body))
	if err := protocol.WriteAll(badJSON, append(hdr[:], body...)); err != nil {
		t.Fatal(err)
	}
	_ = badJSON.SetReadDeadline(time.Now().Add(time.Second))
	msg, err := protocol.ReadFrame(badJSON, protocol.ControlServer)
	if err != nil {
		t.Fatalf("read ERROR for malformed first frame: %v", err)
	}
	if em, ok := msg.(*protocol.ErrorMsg); !ok || em.Code != "PROTOCOL_ERROR" || em.ReqID != 7 {
		t.Fatalf("malformed first frame response = %#v", msg)
	}
	waitConnClosed(t, badJSON, time.Second)
	_ = badJSON.Close()

	// Illegal first-frame type (PING) closes without reply.
	badType, err := env.dialTLS()
	if err != nil {
		t.Fatal(err)
	}
	_ = badType.SetWriteDeadline(time.Now().Add(time.Second))
	_ = protocol.WriteFrame(badType, &protocol.Ping{ReqID: 1})
	waitConnClosed(t, badType, time.Second)
	_ = badType.Close()
	waitSlots(t, env, 0)

	// Per-IP auth limiter: 30 bad AUTHs trigger a 60s cooldown; further
	// connections from the same IP are dropped at accept.
	for i := 0; i < 30; i++ {
		d := env.newMockDevice()
		m := d.authenticate("box-01", strings.Repeat("A", 43), protocol.Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2})
		if !isAuthFailed(m) {
			t.Fatalf("bad AUTH #%d response = %#v", i, m)
		}
		d.close()
	}
	// 31st connection is closed before AUTH (even with a valid token).
	cooled, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatalf("dial during cooldown: %v", err)
	}
	_ = cooled.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := cooled.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection during cooldown was not closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection during cooldown hung")
	}
	_ = cooled.Close()
	// Existing control connection is unaffected by the cooldown.
	dev.ping()
}

func waitSlots(t *testing.T, env *testEnv, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for env.app.DeviceHandshakeSlotsInUse() != want {
		if time.Now().After(deadline) {
			t.Fatalf("handshake slots = %d, want %d", env.app.DeviceHandshakeSlotsInUse(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
