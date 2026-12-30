package app

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"yeebox/server/internal/protocol"
)

func businessStatus(t *testing.T, env *testEnv, host string) int {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
	req.Host = host
	req.RemoteAddr = "127.0.0.1:41000"
	done := make(chan struct{})
	go func() {
		env.app.BusinessHandler().ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
		return rec.Code
	case <-time.After(time.Second):
		t.Fatalf("business request to %s unexpectedly blocked", host)
		return 0
	}
}

func domainSpec() cfgSpec {
	spec := defaultSpec()
	spec.ExtraDevice = map[string]any{
		"mode":        "domain",
		"internalId":  "dev_internal_1",
		"portRanges":  []any{},
		"sourceCidrs": []any{},
	}
	return spec
}

func authDomain(t *testing.T, dev *mockDevice, reportedID, token string, cap protocol.Capacity) *protocol.AuthOK {
	t.Helper()
	req := dev.reqID()
	if err := dev.write(&protocol.Auth{ReqID: req, DeviceID: reportedID, DeviceToken: token, Firmware: "2.1.0", Capacity: cap, Mode: "domain"}); err != nil {
		t.Fatalf("write domain AUTH: %v", err)
	}
	msg, err := dev.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatalf("read AUTH_OK: %v", err)
	}
	ok, is := msg.(*protocol.AuthOK)
	if !is {
		t.Fatalf("expected AUTH_OK, got %#v", msg)
	}
	return ok
}

func TestDomainAuthRuleSyncAndHTTPProxy(t *testing.T) {
	env := newTestEnv(t, domainSpec(), nil)
	dev := env.newMockDevice()
	ack := authDomain(t, dev, "a2b3c4d5e6f7g2h3", env.token, protocol.Capacity{MaxRules: 16, MaxSessions: 4, MaxPending: 2})
	if ack.Mode != "domain" || ack.HeartbeatSec != 30 || ack.DeadSec != 90 {
		t.Fatalf("unexpected domain AUTH_OK: %+v", ack)
	}
	if len(ack.Limits.PortRanges) != 0 || len(ack.Limits.SourceCidrs) != 0 {
		t.Fatalf("domain limits should omit ranges/sources: %+v", ack.Limits)
	}
	// Same token with a different reported id must not overwrite binding.
	dev2 := env.newMockDevice()
	req := dev2.reqID()
	_ = dev2.write(&protocol.Auth{ReqID: req, DeviceID: "b2c3d4e5f6g7h2i3", DeviceToken: env.token, Firmware: "2.1.0", Capacity: protocol.Capacity{MaxRules: 16, MaxSessions: 4, MaxPending: 2}, Mode: "domain"})
	msg, err := dev2.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := msg.(*protocol.ErrorMsg); !ok {
		t.Fatalf("expected AUTH_FAILED for identity conflict, got %#v", msg)
	}
	dev2.close()

	// Probe must not consume binding or disrupt online control.
	probe := env.newMockDevice()
	preq := probe.reqID()
	if err := probe.write(&protocol.Probe{ReqID: preq, DeviceID: "a2b3c4d5e6f7g2h3", DeviceToken: env.token, Firmware: "2.1.0", Capacity: protocol.Capacity{MaxRules: 16, MaxSessions: 4, MaxPending: 2}, Mode: "domain"}); err != nil {
		t.Fatal(err)
	}
	pmsg, err := probe.nextEvent(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pok, ok := pmsg.(*protocol.ProbeOK)
	if !ok || pok.Mode != "domain" || len(pok.Limits.PortRanges) != 0 {
		t.Fatalf("unexpected PROBE_OK: %#v", pmsg)
	}
	probe.close()

	res := dev.mustRuleSync(1, []protocol.Rule{{
		ID: "r7k2pm", Gen: 1, ServiceType: "http", Subdomain: "Office-Web",
		MaxSessions: 1, IdleTimeoutSec: 60, BandwidthKbps: 0,
	}})
	if len(res.Results) != 1 || res.Results[0].Code != "OK" || res.Results[0].PublicHost == nil ||
		*res.Results[0].PublicHost != "office-web.link.pubapp.dev" {
		t.Fatalf("unexpected domain RULE_RESULT: %+v", res.Results)
	}
	// Duplicate label on another rule must fail without changing first route.
	res2 := dev.mustRuleSync(2, []protocol.Rule{
		{ID: "r7k2pm", Gen: 2, ServiceType: "http", Subdomain: "office-web", MaxSessions: 1, IdleTimeoutSec: 60},
		{ID: "other", Gen: 2, ServiceType: "tcp", Subdomain: "office-web", MaxSessions: 1, IdleTimeoutSec: 60},
	})
	if len(res2.Results) != 2 || res2.Results[1].Code != "DOMAIN_IN_USE" || res2.Results[1].PublicHost != nil {
		t.Fatalf("unexpected conflict result: %+v", res2.Results)
	}
	if env.app.lookupDomainRoute("office-web.link.pubapp.dev") == nil {
		t.Fatal("route missing after conflict")
	}

	// Start local echo HTTP target and serve one request through the tunnel.
	targetLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					c.Close()
					return
				}
				body, _ := io.ReadAll(req.Body)
				resp := "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len("hello "+string(body))) +
					"\r\nSet-Cookie: sid=1; Domain=office-web.link.pubapp.dev; Path=/\r\nLocation: http://192.168.1.20:8080/next\r\nConnection: close\r\n\r\nhello " + string(body)
				_, _ = c.Write([]byte(resp))
				c.Close()
			}(c)
		}
	}()

	// Answer OPEN with a paired data connection and echo relay.
	go func() {
		for i := 0; i < 2; i++ {
			ev, err := dev.nextEvent(3 * time.Second)
			if err != nil {
				return
			}
			open, ok := ev.(*protocol.Open)
			if !ok {
				continue
			}
			done, _ := startEchoSessionForOpen(t, env, open, targetLn.Addr().String())
			<-done
		}
	}()

	rec := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "https://office-web.link.pubapp.dev/submit?x=1", strings.NewReader("world"))
	req2.Host = "office-web.link.pubapp.dev"
	req2.RemoteAddr = "127.0.0.1:40000"
	req2.Header.Set("X-Real-IP", "203.0.113.9")
	req2.Header.Set("X-Real-Port", "54321")
	doneReq := make(chan struct{})
	go func() {
		env.app.BusinessHandler().ServeHTTP(rec, req2)
		close(doneReq)
	}()
	select {
	case <-doneReq:
	case <-time.After(6 * time.Second):
		t.Fatal("business request timed out")
	}
	if rec.Code != 200 || rec.Body.String() != "hello world" {
		t.Fatalf("business response %d %q", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "https://office-web.link.pubapp.dev/next" {
		t.Fatalf("unexpected rewritten location %q", loc)
	}
	if ck := rec.Header().Get("Set-Cookie"); strings.Contains(strings.ToLower(ck), "domain=") {
		t.Fatalf("cookie domain not stripped: %q", ck)
	}

	// Unknown / multi-level hosts are rejected.
	rec404 := httptest.NewRecorder()
	r404 := httptest.NewRequest(http.MethodGet, "https://unknown.link.pubapp.dev/", nil)
	r404.Host = "unknown.link.pubapp.dev"
	r404.RemoteAddr = "127.0.0.1:40001"
	env.app.BusinessHandler().ServeHTTP(rec404, r404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("unknown host status=%d", rec404.Code)
	}
	recMulti := httptest.NewRecorder()
	rMulti := httptest.NewRequest(http.MethodGet, "https://a.b.link.pubapp.dev/", nil)
	rMulti.Host = "a.b.link.pubapp.dev"
	rMulti.RemoteAddr = "127.0.0.1:40001"
	env.app.BusinessHandler().ServeHTTP(recMulti, rMulti)
	if recMulti.Code != http.StatusNotFound {
		t.Fatalf("multi-level host status=%d", recMulti.Code)
	}
	// Non-loopback direct access is rejected.
	recForbidden := httptest.NewRecorder()
	rBad := httptest.NewRequest(http.MethodGet, "https://office-web.link.pubapp.dev/", nil)
	rBad.Host = "office-web.link.pubapp.dev"
	rBad.RemoteAddr = "203.0.113.5:1234"
	env.app.BusinessHandler().ServeHTTP(recForbidden, rBad)
	if recForbidden.Code != http.StatusForbidden {
		t.Fatalf("non-loopback status=%d", recForbidden.Code)
	}
	dev.close()
}

func TestDomainHTTPProxyReusesTunnelConnection(t *testing.T) {
	env := newTestEnv(t, domainSpec(), nil)
	dev := env.newMockDevice()
	authDomain(t, dev, "a2b3c4d5e6f7g2h3", env.token, protocol.Capacity{MaxRules: 16, MaxSessions: 4, MaxPending: 2})
	res := dev.mustRuleSync(1, []protocol.Rule{{
		ID: "reuse", Gen: 1, ServiceType: "http", Subdomain: "reuse",
		MaxSessions: 1, IdleTimeoutSec: 30,
	}})
	if res.Results[0].Code != "OK" || res.Results[0].PublicHost == nil ||
		*res.Results[0].PublicHost != "reuse.link.pubapp.dev" {
		t.Fatalf("rule sync: %+v", res.Results)
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok:"+r.URL.Path)
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")

	doRequest := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://reuse.link.pubapp.dev"+path, nil)
		req.Host = "reuse.link.pubapp.dev"
		req.RemoteAddr = "127.0.0.1:40000"
		done := make(chan struct{})
		go func() {
			env.app.BusinessHandler().ServeHTTP(rec, req)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("business request %s timed out", path)
		}
		return rec
	}

	// First request opens one tunnel session.
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://reuse.link.pubapp.dev/first", nil)
		req.Host = "reuse.link.pubapp.dev"
		req.RemoteAddr = "127.0.0.1:40000"
		env.app.BusinessHandler().ServeHTTP(rec, req)
		first <- rec
	}()
	open := readOpen(t, dev, 3*time.Second)
	done, _ := startEchoSessionForOpen(t, env, open, targetAddr)
	select {
	case rec := <-first:
		if rec.Code != http.StatusOK || rec.Body.String() != "ok:/first" {
			t.Fatalf("first response %d %q", rec.Code, rec.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first request timed out")
	}
	_ = done

	// The second request must reuse the pooled tunnel session and target
	// connection instead of opening a new session (only one OPEN may arrive).
	rec2 := doRequest("/second")
	if rec2.Code != http.StatusOK || rec2.Body.String() != "ok:/second" {
		t.Fatalf("second response %d %q", rec2.Code, rec2.Body.String())
	}
	if msg, err := dev.nextEvent(250 * time.Millisecond); !errors.Is(err, errMockTimeout) {
		t.Fatalf("expected no second OPEN, got msg=%#v err=%v", msg, err)
	}
	dev.close()
}

func TestDomainRenamePauseAndOfflineStatus(t *testing.T) {
	env := newTestEnv(t, domainSpec(), nil)
	dev := env.newMockDevice()
	authDomain(t, dev, "a2b3c4d5e6f7g2h3", env.token, protocol.Capacity{MaxRules: 16, MaxSessions: 4, MaxPending: 2})

	res := dev.mustRuleSync(1, []protocol.Rule{{
		ID: "r1", Gen: 1, ServiceType: "http", Subdomain: "old", MaxSessions: 1, IdleTimeoutSec: 60,
	}})
	if res.Results[0].Code != "OK" || res.Results[0].PublicHost == nil || *res.Results[0].PublicHost != "old.link.pubapp.dev" {
		t.Fatalf("initial publish: %+v", res.Results)
	}
	res = dev.mustRuleSync(2, []protocol.Rule{{
		ID: "r1", Gen: 2, ServiceType: "http", Subdomain: "new", MaxSessions: 1, IdleTimeoutSec: 60,
	}})
	if res.Results[0].Code != "OK" || res.Results[0].PublicHost == nil || *res.Results[0].PublicHost != "new.link.pubapp.dev" {
		t.Fatalf("rename publish: %+v", res.Results)
	}
	if env.app.lookupDomainRoute("old.link.pubapp.dev") != nil {
		t.Fatal("old route still present after rename")
	}
	if env.app.lookupDomainRoute("new.link.pubapp.dev") == nil {
		t.Fatal("new route missing after rename")
	}
	if got := businessStatus(t, env, "old.link.pubapp.dev"); got != http.StatusNotFound {
		t.Fatalf("old host status=%d, want 404", got)
	}
	if got := businessStatus(t, env, "unknown.link.pubapp.dev"); got != http.StatusNotFound {
		t.Fatalf("unknown host status=%d, want 404", got)
	}

	// Another rule claims "taken"; renaming r1 to it must fail and keep r1's
	// current ownership record unchanged.
	res = dev.mustRuleSync(3, []protocol.Rule{
		{ID: "r1", Gen: 3, ServiceType: "http", Subdomain: "new", MaxSessions: 1, IdleTimeoutSec: 60},
		{ID: "r2", Gen: 3, ServiceType: "tcp", Subdomain: "taken", MaxSessions: 1, IdleTimeoutSec: 60},
	})
	if res.Results[0].Code != "OK" || res.Results[1].Code != "OK" {
		t.Fatalf("rule setup: %+v", res.Results)
	}
	res = dev.mustRuleSync(4, []protocol.Rule{
		{ID: "r1", Gen: 4, ServiceType: "http", Subdomain: "taken", MaxSessions: 1, IdleTimeoutSec: 60},
		{ID: "r2", Gen: 4, ServiceType: "tcp", Subdomain: "taken", MaxSessions: 1, IdleTimeoutSec: 60},
	})
	if res.Results[0].Code != "DOMAIN_IN_USE" || res.Results[0].PublicHost != nil {
		t.Fatalf("conflicting rename result: %+v", res.Results[0])
	}
	if res.Results[1].Code != "OK" || res.Results[1].PublicHost == nil || *res.Results[1].PublicHost != "taken.link.pubapp.dev" {
		t.Fatalf("other rule disturbed by conflict: %+v", res.Results[1])
	}
	cur, ok, err := env.app.domainRegistry().CurrentDomain("dev_internal_1", "r1")
	if err != nil || !ok || cur.Label != "new" {
		t.Fatalf("ownership changed on failed rename: %+v ok=%v err=%v", cur, ok, err)
	}
	// Reverting to the owned label republishes it.
	res = dev.mustRuleSync(5, []protocol.Rule{
		{ID: "r1", Gen: 5, ServiceType: "http", Subdomain: "new", MaxSessions: 1, IdleTimeoutSec: 60},
		{ID: "r2", Gen: 5, ServiceType: "tcp", Subdomain: "taken", MaxSessions: 1, IdleTimeoutSec: 60},
	})
	if res.Results[0].Code != "OK" || res.Results[0].PublicHost == nil || *res.Results[0].PublicHost != "new.link.pubapp.dev" {
		t.Fatalf("revert rename: %+v", res.Results[0])
	}

	// Administrator pause stops new admissions with 503 until resumed.
	if err := env.app.SetDomainPaused("dev_internal_1", "r1", true); err != nil {
		t.Fatal(err)
	}
	if got := businessStatus(t, env, "new.link.pubapp.dev"); got != http.StatusServiceUnavailable {
		t.Fatalf("paused rule status=%d, want 503", got)
	}
	if err := env.app.SetDomainPaused("dev_internal_1", "r1", false); err != nil {
		t.Fatal(err)
	}
	route := env.app.lookupDomainRoute("new.link.pubapp.dev")
	if route == nil {
		t.Fatal("route missing before offline check")
	}
	if status, msg := env.app.routeAvailable(route); status != 0 {
		t.Fatalf("resumed route unavailable: %d %s", status, msg)
	}

	// Offline assigned label returns 503, unknown stays 404. Ownership rows
	// survive the disconnect.
	dev.close()
	deadline := time.Now().Add(3 * time.Second)
	for env.app.lookupDomainRoute("new.link.pubapp.dev") != nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if env.app.lookupDomainRoute("new.link.pubapp.dev") != nil {
		t.Fatal("route still present after control close")
	}
	if got := businessStatus(t, env, "new.link.pubapp.dev"); got != http.StatusServiceUnavailable {
		t.Fatalf("offline assigned host status=%d, want 503", got)
	}
	if got := businessStatus(t, env, "old.link.pubapp.dev"); got != http.StatusNotFound {
		t.Fatalf("historical host status=%d, want 404", got)
	}
	if cur, ok, _ := env.app.domainRegistry().CurrentDomain("dev_internal_1", "r1"); !ok || cur.Label != "new" {
		t.Fatalf("offline current domain lost: %+v ok=%v", cur, ok)
	}
}

func writeWSClientFrame(w io.Writer, op byte, payload []byte) error {
	hdr := []byte{0x80 | op}
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 65535:
		hdr = append(hdr, 0x80|126, 0, 0)
		binary.BigEndian.PutUint16(hdr[len(hdr)-2:], uint16(n))
	default:
		hdr = append(hdr, 0x80|127, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(hdr[len(hdr)-8:], uint64(n))
	}
	mask := [4]byte{0x11, 0x22, 0x33, 0x44}
	hdr = append(hdr, mask[:]...)
	body := make([]byte, n)
	for i := range payload {
		body[i] = payload[i] ^ mask[i%4]
	}
	_, err := w.Write(append(hdr, body...))
	return err
}

func readWSServerFrame(r *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	op := h[0] & 0x0f
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if h[1]&0x80 != 0 {
		var mask [4]byte
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
		return 0, nil, io.ErrUnexpectedEOF
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return op, payload, nil
}

func TestDomainTCPWebSocketHalfClose(t *testing.T) {
	env := newTestEnv(t, domainSpec(), nil)
	dev := env.newMockDevice()
	authDomain(t, dev, "a2b3c4d5e6f7g2h3", env.token, protocol.Capacity{MaxRules: 16, MaxSessions: 4, MaxPending: 2})
	res := dev.mustRuleSync(1, []protocol.Rule{{
		ID: "tcp1", Gen: 1, ServiceType: "tcp", Subdomain: "tcp", MaxSessions: 1, IdleTimeoutSec: 30,
	}})
	if res.Results[0].Code != "OK" || res.Results[0].PublicHost == nil || *res.Results[0].PublicHost != "tcp.link.pubapp.dev" {
		t.Fatalf("tcp rule sync: %+v", res.Results)
	}

	// Device side: answer OPEN with a paired data TLS session that sends a
	// banner + FIN, then records whatever the visitor sends after server FIN.
	deviceResult := make(chan string, 1)
	go func() {
		ev, err := dev.nextEvent(3 * time.Second)
		if err != nil {
			deviceResult <- "no open: " + err.Error()
			return
		}
		open, ok := ev.(*protocol.Open)
		if !ok {
			deviceResult <- "unexpected event"
			return
		}
		dataConn := env.dialData()
		msg, err := bindData(t, dataConn, &protocol.Bind{
			ReqID: 1, ControlID: open.ControlID, RuleID: open.RuleID, Gen: open.Gen,
			SessionID: open.SessionID, Ticket: open.Ticket,
		})
		if err != nil {
			deviceResult <- "bind error: " + err.Error()
			return
		}
		if _, ok := msg.(*protocol.Ready); !ok {
			deviceResult <- "expected READY"
			return
		}
		_ = protocol.WriteFrame(dataConn, &protocol.Data{Payload: []byte("banner")})
		_ = protocol.WriteFrame(dataConn, &protocol.Fin{})
		var got []byte
		sawFin := false
		_ = dataConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		for !sawFin {
			fr, err := protocol.ReadFrame(dataConn, protocol.DataDevice)
			if err != nil {
				deviceResult <- "read frames: " + err.Error()
				_ = dataConn.Close()
				return
			}
			switch m := fr.(type) {
			case *protocol.Data:
				got = append(got, m.Payload...)
			case *protocol.Fin:
				sawFin = true
			}
		}
		_ = dataConn.Close()
		deviceResult <- string(got)
	}()

	srv := httptest.NewServer(env.app.BusinessHandler())
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	req := "GET /_yb/tcp HTTP/1.1\r\n" +
		"Host: tcp.link.pubapp.dev\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, " 101 ") {
		t.Fatalf("upgrade failed: %q %v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var banner string
	sawServerFin := false
	for !sawServerFin {
		op, payload, err := readWSServerFrame(br)
		if err != nil {
			t.Fatalf("read ws frame: %v", err)
		}
		if op != 0x2 || len(payload) == 0 {
			continue
		}
		switch payload[0] {
		case 0x01:
			banner += string(payload[1:])
		case 0x02:
			sawServerFin = true
		}
	}
	if banner != "banner" {
		t.Fatalf("banner=%q", banner)
	}
	// Half-close from server side must not tear down the client->server
	// direction; send data and FIN after receiving server FIN.
	if err := writeWSClientFrame(conn, 0x2, append([]byte{0x01}, []byte("late")...)); err != nil {
		t.Fatalf("write after server FIN: %v", err)
	}
	if err := writeWSClientFrame(conn, 0x2, []byte{0x02}); err != nil {
		t.Fatalf("write client FIN: %v", err)
	}
	select {
	case got := <-deviceResult:
		if got != "late" {
			t.Fatalf("device received %q, want late", got)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("device did not receive half-closed response direction")
	}
}

func TestRewriteLocationPreservesExternalRedirects(t *testing.T) {
	cases := []struct {
		loc      string
		pub      string
		internal string
		want     string
	}{
		{"/login?next=1#top", "nas.link.pubapp.dev", "", "/login?next=1#top"},
		{"http://nas.link.pubapp.dev/app?a=1#h", "nas.link.pubapp.dev", "", "https://nas.link.pubapp.dev/app?a=1#h"},
		{"http://partner.example/login?x=1#f", "nas.link.pubapp.dev", "", "http://partner.example/login?x=1#f"},
		{"https://partner.example/oauth?s=2#end", "nas.link.pubapp.dev", "", "https://partner.example/oauth?s=2#end"},
		{"http://192.168.1.20:8080/home?k=v#p", "nas.link.pubapp.dev", "", "https://nas.link.pubapp.dev/home?k=v#p"},
		{"https://nas.home.example/dash?tab=1", "nas.link.pubapp.dev", "nas.home.example", "https://nas.link.pubapp.dev/dash?tab=1"},
		{"http://nas/index", "nas.link.pubapp.dev", "", "https://nas.link.pubapp.dev/index"},
	}
	for _, tc := range cases {
		got := rewriteLocation(tc.loc, tc.pub, tc.internal)
		if got != tc.want {
			t.Errorf("rewriteLocation(%q, %q, %q) = %q, want %q", tc.loc, tc.pub, tc.internal, got, tc.want)
		}
	}
}

func TestDomainTCPClientHalfClosePreservesTail(t *testing.T) {
	env := newTestEnv(t, domainSpec(), nil)
	dev := env.newMockDevice()
	authDomain(t, dev, "a2b3c4d5e6f7g2h3", env.token, protocol.Capacity{MaxRules: 16, MaxSessions: 4, MaxPending: 2})
	res := dev.mustRuleSync(1, []protocol.Rule{{
		ID: "tcp2", Gen: 1, ServiceType: "tcp", Subdomain: "tail", MaxSessions: 1, IdleTimeoutSec: 30,
	}})
	if res.Results[0].Code != "OK" {
		t.Fatalf("tcp rule sync: %+v", res.Results)
	}

	wantTail := strings.Repeat("0123456789abcdef", 2048) // 32 KiB tail after client FIN
	go func() {
		ev, err := dev.nextEvent(3 * time.Second)
		if err != nil {
			return
		}
		open, ok := ev.(*protocol.Open)
		if !ok {
			return
		}
		dataConn := env.dialData()
		defer dataConn.Close()
		msg, err := bindData(t, dataConn, &protocol.Bind{
			ReqID: 1, ControlID: open.ControlID, RuleID: open.RuleID, Gen: open.Gen,
			SessionID: open.SessionID, Ticket: open.Ticket,
		})
		if err != nil {
			return
		}
		if _, ok := msg.(*protocol.Ready); !ok {
			return
		}
		// Wait for client FIN first.
		_ = dataConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			fr, err := protocol.ReadFrame(dataConn, protocol.DataDevice)
			if err != nil {
				return
			}
			if _, ok := fr.(*protocol.Fin); ok {
				break
			}
		}
		// Write large response tail in chunks and immediately send FIN.
		for off := 0; off < len(wantTail); off += 2048 {
			end := off + 2048
			if end > len(wantTail) {
				end = len(wantTail)
			}
			if err := protocol.WriteFrame(dataConn, &protocol.Data{Payload: []byte(wantTail[off:end])}); err != nil {
				return
			}
		}
		_ = protocol.WriteFrame(dataConn, &protocol.Fin{})
	}()

	srv := httptest.NewServer(env.app.BusinessHandler())
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	req := "GET /_yb/tcp HTTP/1.1\r\n" +
		"Host: tail.link.pubapp.dev\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, " 101 ") {
		t.Fatalf("upgrade failed: %q %v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	// Send client request + FIN immediately, then read slowly.
	if err := writeWSClientFrame(conn, 0x2, append([]byte{0x01}, []byte("req")...)); err != nil {
		t.Fatal(err)
	}
	if err := writeWSClientFrame(conn, 0x2, []byte{0x02}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var got strings.Builder
	sawFin := false
	for !sawFin {
		op, payload, err := readWSServerFrame(br)
		if err != nil {
			t.Fatalf("read ws frame after %d bytes: %v", got.Len(), err)
		}
		if op == 0x2 && len(payload) > 0 {
			switch payload[0] {
			case 0x01:
				got.Write(payload[1:])
			case 0x02:
				sawFin = true
			}
		} else if op == 0x8 {
			break
		}
	}
	if got.String() != wantTail {
		t.Fatalf("received %d bytes, want %d bytes", got.Len(), len(wantTail))
	}
}
