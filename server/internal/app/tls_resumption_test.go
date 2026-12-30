package app

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// The fixed tunnel listener must allow TLS 1.2 session ticket resumption so the
// firmware can cache one ticket and shorten reconnect/data handshakes.
func TestAccessListenerTLS12SessionResumption(t *testing.T) {
	env := newTestEnv(t, domainSpec(), nil)
	cache := tls.NewLRUClientSessionCache(4)
	dial := func() *tls.Conn {
		t.Helper()
		d := &net.Dialer{Timeout: 2 * time.Second}
		cfg := &tls.Config{
			InsecureSkipVerify: true, // test-only self-signed loopback certificate
			ServerName:         "yeebox.test",
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
			ClientSessionCache: cache,
		}
		c, err := tls.DialWithDialer(d, "tcp4", env.accessAddr(), cfg)
		if err != nil {
			t.Fatalf("TLS dial: %v", err)
		}
		return c
	}

	first := dial()
	firstState := first.ConnectionState()
	_ = first.Close()
	if firstState.DidResume {
		t.Fatal("first connection unexpectedly resumed a session")
	}

	second := dial()
	secondState := second.ConnectionState()
	_ = second.Close()
	if !secondState.DidResume {
		t.Fatal("second connection did not resume the TLS 1.2 session ticket")
	}
}
