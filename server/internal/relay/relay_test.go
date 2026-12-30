package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"yeebox/server/internal/protocol"
	"yeebox/server/internal/testutil"
)

func tlsCert(t *testing.T) tls.Certificate {
	t.Helper()
	c, err := testutil.WriteSelfSignedCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(c.CertPEM, c.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newTCPPair(t *testing.T) (client, server *net.TCPConn) {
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
	select {
	case srv := <-ch:
		t.Cleanup(func() { cli.Close(); srv.Close() })
		return cli, srv
	case err := <-errc:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("accept timeout")
	}
	return nil, nil
}

func newTLSPair(t *testing.T, cert tls.Certificate) (server, client *tls.Conn) {
	t.Helper()
	rawClient, rawServer := newTCPPair(t)
	srvCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	cliCfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	server = tls.Server(rawServer, srvCfg)
	client = tls.Client(rawClient, cliCfg)
	errCh := make(chan error, 2)
	go func() { errCh <- server.Handshake() }()
	go func() { errCh <- client.Handshake() }()
	for i := 0; i < 2; i++ {
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("TLS handshake: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("TLS handshake timeout")
		}
	}
	return server, client
}

type relayHarness struct {
	pubClient *net.TCPConn
	pubServer *net.TCPConn
	devConn   *tls.Conn // device side of data TLS
	dataSrv   *tls.Conn // relay side
	resCh     chan Result
	cancel    context.CancelFunc
}

func startRelay(t *testing.T, cfg Config) *relayHarness {
	t.Helper()
	cert := tlsCert(t)
	pubClient, pubServer := newTCPPair(t)
	dataSrv, devConn := newTLSPair(t, cert)
	if cfg.WriteTimeout == 0 {
		cfg.WriteTimeout = 2 * time.Second
	}
	if cfg.DrainTimeout == 0 {
		cfg.DrainTimeout = 2 * time.Second
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 10 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &relayHarness{
		pubClient: pubClient, pubServer: pubServer, devConn: devConn, dataSrv: dataSrv,
		resCh: make(chan Result, 1), cancel: cancel,
	}
	go func() {
		res := Run(ctx, pubServer, dataSrv, cfg)
		h.resCh <- res
	}()
	t.Cleanup(func() {
		cancel()
		pubClient.Close()
		devConn.Close()
	})
	return h
}

func (h *relayHarness) wait(t *testing.T, timeout time.Duration) Result {
	t.Helper()
	select {
	case res := <-h.resCh:
		return res
	case <-time.After(timeout):
		t.Fatalf("relay did not finish within %v", timeout)
		return Result{}
	}
}

func (h *relayHarness) mustNotFinish(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case res := <-h.resCh:
		t.Fatalf("relay finished unexpectedly: %+v", res)
	case <-time.After(d):
	}
}

func TestRelayNormalHalfClose(t *testing.T) {
	var up, down atomic.Int64
	h := startRelay(t, Config{BytesUp: &up, BytesDown: &down})
	// Public client writes request and half-closes.
	req := []byte("GET / HTTP/1.1\r\n\r\nhello world\x00")
	if _, err := h.pubClient.Write(req); err != nil {
		t.Fatal(err)
	}
	if err := h.pubClient.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// Device reads DATA frames + FIN.
	var got []byte
	sawFin := false
	for !sawFin {
		_ = h.devConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		msg, err := protocol.ReadFrame(h.devConn, protocol.DataServer)
		if err != nil {
			t.Fatalf("device read: %v", err)
		}
		switch m := msg.(type) {
		case *protocol.Data:
			got = append(got, m.Payload...)
		case *protocol.Fin:
			sawFin = true
		default:
			t.Fatalf("unexpected frame %T", msg)
		}
	}
	if !bytes.Equal(got, req) {
		t.Fatalf("device got %q, want %q", got, req)
	}
	// Device sends response DATA + FIN and closes TLS.
	resp := []byte("HTTP/1.1 200 OK\r\n\r\nresponse\x00bytes")
	_ = h.devConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err := protocol.WriteFrame(h.devConn, &protocol.Data{Payload: resp}); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(h.devConn, &protocol.Fin{}); err != nil {
		t.Fatal(err)
	}
	_ = h.devConn.Close()
	// Public client receives full response then EOF.
	_ = h.pubClient.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotResp, err := io.ReadAll(h.pubClient)
	if err != nil {
		t.Fatalf("public read: %v", err)
	}
	if !bytes.Equal(gotResp, resp) {
		t.Fatalf("public got %q, want %q", gotResp, resp)
	}
	res := h.wait(t, 3*time.Second)
	if !res.Normal || res.Canceled || res.Code != "" {
		t.Fatalf("result = %+v, want Normal", res)
	}
	if down.Load() != int64(len(req)) || up.Load() != int64(len(resp)) {
		t.Fatalf("byte counters up=%d down=%d, want up=%d down=%d", up.Load(), down.Load(), len(resp), len(req))
	}
}

func TestRelayIdleTimeout(t *testing.T) {
	h := startRelay(t, Config{IdleTimeout: 120 * time.Millisecond})
	start := time.Now()
	res := h.wait(t, 2*time.Second)
	elapsed := time.Since(start)
	if res.Normal || res.Canceled || res.Code != CodeIdleTimeout {
		t.Fatalf("result = %+v, want IDLE_TIMEOUT", res)
	}
	if elapsed < 80*time.Millisecond {
		t.Fatalf("idle timeout fired too early: %v", elapsed)
	}
	// Both sockets are closed by the relay.
	_ = h.pubClient.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := h.pubClient.Read(make([]byte, 1)); err == nil {
		t.Fatal("public socket still open after idle timeout")
	}
}

func TestRelayIdleResetByPayload(t *testing.T) {
	h := startRelay(t, Config{IdleTimeout: 180 * time.Millisecond})
	// Keep the session alive beyond the idle timeout with valid payload bytes
	// flowing in both directions.
	for i := 0; i < 4; i++ {
		time.Sleep(70 * time.Millisecond)
		if _, err := h.pubClient.Write([]byte("x")); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		_ = h.devConn.SetReadDeadline(time.Now().Add(time.Second))
		msg, err := protocol.ReadFrame(h.devConn, protocol.DataServer)
		if err != nil {
			t.Fatalf("device read %d: %v", i, err)
		}
		data, ok := msg.(*protocol.Data)
		if !ok || string(data.Payload) != "x" {
			t.Fatalf("unexpected frame %#v", msg)
		}
		// Reply so both directions see progress.
		_ = h.devConn.SetWriteDeadline(time.Now().Add(time.Second))
		if err := protocol.WriteFrame(h.devConn, &protocol.Data{Payload: []byte("y")}); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1)
		_ = h.pubClient.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(h.pubClient, buf); err != nil {
			t.Fatalf("public read %d: %v", i, err)
		}
	}
	// Total elapsed (~280ms) exceeds the 180ms idle timeout; session must survive.
	h.mustNotFinish(t, 10*time.Millisecond)
	h.cancel()
	res := h.wait(t, 2*time.Second)
	if !res.Canceled {
		t.Fatalf("expected canceled result, got %+v", res)
	}
}

func TestRelayRemoteRST(t *testing.T) {
	h := startRelay(t, Config{})
	_ = h.devConn.SetWriteDeadline(time.Now().Add(time.Second))
	if err := protocol.WriteFrame(h.devConn, &protocol.Rst{Code: "IO_ERROR"}); err != nil {
		t.Fatal(err)
	}
	res := h.wait(t, 2*time.Second)
	if res.Normal || !res.Remote || res.Code != "IO_ERROR" {
		t.Fatalf("result = %+v, want remote IO_ERROR", res)
	}
	_ = h.pubClient.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := h.pubClient.Read(make([]byte, 1)); err == nil {
		t.Fatal("public socket still open after RST")
	}
}

func TestRelayRepeatedFINIsProtocolError(t *testing.T) {
	h := startRelay(t, Config{})
	_ = h.devConn.SetWriteDeadline(time.Now().Add(time.Second))
	if err := protocol.WriteFrame(h.devConn, &protocol.Fin{}); err != nil {
		t.Fatal(err)
	}
	// Public read side sees EOF (half-close) while the session stays alive.
	_ = h.pubClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := h.pubClient.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("public read after FIN: %v, want EOF", err)
	}
	h.mustNotFinish(t, 30*time.Millisecond)
	if err := protocol.WriteFrame(h.devConn, &protocol.Fin{}); err != nil {
		t.Fatal(err)
	}
	res := h.wait(t, 2*time.Second)
	if res.Normal || res.Code != CodeProtocolError {
		t.Fatalf("result = %+v, want PROTOCOL_ERROR", res)
	}
	// Best-effort RST PROTOCOL_ERROR on data conn.
	_ = h.devConn.SetReadDeadline(time.Now().Add(time.Second))
	sawRST := false
	for {
		msg, err := protocol.ReadFrame(h.devConn, protocol.DataServer)
		if err != nil {
			break
		}
		if rst, ok := msg.(*protocol.Rst); ok && rst.Code == CodeProtocolError {
			sawRST = true
		}
	}
	if !sawRST {
		t.Fatal("expected RST PROTOCOL_ERROR on data connection")
	}
}

func TestRelayDataAfterFINIsProtocolError(t *testing.T) {
	h := startRelay(t, Config{})
	_ = h.devConn.SetWriteDeadline(time.Now().Add(time.Second))
	if err := protocol.WriteFrame(h.devConn, &protocol.Data{Payload: []byte("abc")}); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(h.devConn, &protocol.Fin{}); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(h.devConn, &protocol.Data{Payload: []byte("late")}); err != nil {
		t.Fatal(err)
	}
	// Public gets the first DATA then EOF? The relay may finish before writing
	// "late"; it must not deliver data after FIN.
	_ = h.pubClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, _ := io.ReadAll(h.pubClient)
	if string(got) != "abc" {
		t.Fatalf("public received %q, want only %q", got, "abc")
	}
	res := h.wait(t, 2*time.Second)
	if res.Normal || res.Code != CodeProtocolError {
		t.Fatalf("result = %+v, want PROTOCOL_ERROR", res)
	}
}

func TestRelayTLSCloseWithoutFINIsFailure(t *testing.T) {
	h := startRelay(t, Config{})
	_ = h.devConn.Close() // TLS close_notify without FIN
	res := h.wait(t, 2*time.Second)
	if res.Normal || res.Code != CodeProtocolError {
		t.Fatalf("result = %+v, want PROTOCOL_ERROR (TLS EOF is not a business FIN)", res)
	}
}

func TestRelayBothFINDrainTimeoutIsFailure(t *testing.T) {
	h := startRelay(t, Config{DrainTimeout: 150 * time.Millisecond})
	// Device sends FIN first; server propagates CloseWrite.
	_ = h.devConn.SetWriteDeadline(time.Now().Add(time.Second))
	if err := protocol.WriteFrame(h.devConn, &protocol.Fin{}); err != nil {
		t.Fatal(err)
	}
	_ = h.pubClient.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := h.pubClient.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("public read after FIN: %v", err)
	}
	// Public half-closes too -> server sends FIN; both FIN handled, drain clock starts.
	if err := h.pubClient.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// Device keeps TLS open without EOF: drain must time out as a failure.
	start := time.Now()
	res := h.wait(t, 2*time.Second)
	if res.Normal || res.Code == "" {
		t.Fatalf("result = %+v, want failure after drain timeout", res)
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Fatalf("drain timeout fired too early: %v", elapsed)
	}
}

func TestRelayExternalCancel(t *testing.T) {
	h := startRelay(t, Config{})
	h.cancel()
	res := h.wait(t, 2*time.Second)
	if !res.Canceled || res.Normal {
		t.Fatalf("result = %+v, want Canceled", res)
	}
}

func TestRelayHalfCloseKeepsReverseDirection(t *testing.T) {
	h := startRelay(t, Config{})
	// Public half-closes immediately; device responds later after a delay.
	if err := h.pubClient.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// Device reads FIN.
	_ = h.devConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	msg, err := protocol.ReadFrame(h.devConn, protocol.DataServer)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := msg.(*protocol.Fin); !ok {
		t.Fatalf("expected FIN, got %#v", msg)
	}
	time.Sleep(60 * time.Millisecond)
	// Reverse direction still alive: device sends DATA + FIN after delay.
	_ = h.devConn.SetWriteDeadline(time.Now().Add(time.Second))
	if err := protocol.WriteFrame(h.devConn, &protocol.Data{Payload: []byte("delayed response")}); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(h.devConn, &protocol.Fin{}); err != nil {
		t.Fatal(err)
	}
	_ = h.devConn.Close()
	_ = h.pubClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(h.pubClient)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "delayed response" {
		t.Fatalf("got %q", got)
	}
	res := h.wait(t, 2*time.Second)
	if !res.Normal {
		t.Fatalf("result = %+v, want Normal", res)
	}
}
