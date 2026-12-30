package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"regexp"
	"sync"
	"testing"
	"time"
)

var tokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func TestGenerateToken(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 16; i++ {
		raw, hash, err := GenerateToken()
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) != TokenRawLen || !tokenRe.MatchString(raw) {
			t.Fatalf("raw token format invalid: %q", raw)
		}
		if len(hash) != TokenHashHexLen {
			t.Fatalf("hash length %d", len(hash))
		}
		sum := sha256.Sum256([]byte(raw))
		if hash != hex.EncodeToString(sum[:]) {
			t.Fatalf("hash mismatch")
		}
		if seen[raw] {
			t.Fatalf("duplicate token generated")
		}
		seen[raw] = true
	}
}

func TestHashToken(t *testing.T) {
	// Known SHA-256 of "abc".
	if got := HashToken("abc"); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("HashToken(abc) = %s", got)
	}
}

func TestVerifyToken(t *testing.T) {
	raw1, hash1, _ := GenerateToken()
	raw2, hash2, _ := GenerateToken()
	if !VerifyToken(raw1, []string{hash1}) {
		t.Fatal("valid token rejected")
	}
	if !VerifyToken(raw2, []string{hash1, hash2}) {
		t.Fatal("second rotated hash rejected")
	}
	if VerifyToken(raw1, []string{hash2}) {
		t.Fatal("wrong token accepted")
	}
	if VerifyToken(raw1, nil) {
		t.Fatal("empty hash list accepted")
	}
	if VerifyToken(raw1, []string{"short", hash1}) != true {
		t.Fatal("valid hash after wrong-length hash rejected")
	}
	if VerifyToken(raw1, []string{"<替换为64位小写十六进制摘要>"}) {
		t.Fatal("placeholder hash accepted")
	}
}

func TestLimiterCooldownFlow(t *testing.T) {
	now := time.Unix(1000, 0)
	lim := NewLimiter(func() time.Time { return now })
	ip := netip.MustParseAddr("198.51.100.7")
	for i := 0; i < LimiterMaxFailures-1; i++ {
		if ok, _ := lim.Check(ip); !ok {
			t.Fatalf("blocked early at failure %d", i)
		}
		lim.RecordFailure(ip)
	}
	if ok, _ := lim.Check(ip); !ok {
		t.Fatal("blocked before 30th failure")
	}
	lim.RecordFailure(ip) // 30th failure triggers cooldown
	ok, retry := lim.Check(ip)
	if ok || retry != LimiterCooldown {
		t.Fatalf("after 30 failures: ok=%v retry=%v", ok, retry)
	}
	// Other IPs are unaffected.
	other := netip.MustParseAddr("198.51.100.8")
	if ok, _ := lim.Check(other); !ok {
		t.Fatal("other IP blocked")
	}
	now = now.Add(30 * time.Second)
	ok, retry = lim.Check(ip)
	if ok || retry != 30*time.Second {
		t.Fatalf("mid cooldown: ok=%v retry=%v", ok, retry)
	}
	// Failures during cooldown do not extend it.
	lim.RecordFailure(ip)
	now = now.Add(30 * time.Second)
	if ok, retry := lim.Check(ip); !ok || retry != 0 {
		t.Fatalf("cooldown did not end: ok=%v retry=%v", ok, retry)
	}
	// Fresh slate: 29 more failures allowed.
	for i := 0; i < LimiterMaxFailures-1; i++ {
		lim.RecordFailure(ip)
	}
	if ok, _ := lim.Check(ip); !ok {
		t.Fatal("blocked after only 29 post-cooldown failures")
	}
}

func TestLimiterWindowExpiry(t *testing.T) {
	now := time.Unix(2000, 0)
	lim := NewLimiter(func() time.Time { return now })
	ip := netip.MustParseAddr("203.0.113.9")
	for i := 0; i < 20; i++ {
		lim.RecordFailure(ip)
	}
	now = now.Add(61 * time.Second)
	for i := 0; i < 29; i++ {
		lim.RecordFailure(ip)
	}
	if ok, _ := lim.Check(ip); !ok {
		t.Fatal("window did not reset failure count")
	}
	lim.RecordFailure(ip)
	if ok, _ := lim.Check(ip); ok {
		t.Fatal("30 failures inside new window did not trigger cooldown")
	}
}

func TestLimiterSuccessResets(t *testing.T) {
	now := time.Unix(3000, 0)
	lim := NewLimiter(func() time.Time { return now })
	ip := netip.MustParseAddr("203.0.113.10")
	for i := 0; i < 29; i++ {
		lim.RecordFailure(ip)
	}
	lim.RecordSuccess(ip)
	if lim.Len() != 0 {
		t.Fatalf("entries after success = %d", lim.Len())
	}
	for i := 0; i < 29; i++ {
		lim.RecordFailure(ip)
	}
	if ok, _ := lim.Check(ip); !ok {
		t.Fatal("success did not reset failure counter")
	}
}

func TestLimiterBoundedTable(t *testing.T) {
	now := time.Unix(4000, 0)
	lim := NewLimiter(func() time.Time { return now })
	for i := 0; i < 5000; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		lim.RecordFailure(ip)
		if lim.Len() > LimiterMaxEntries {
			t.Fatalf("limiter table exceeded bound: %d", lim.Len())
		}
	}
	if lim.Len() != LimiterMaxEntries {
		t.Fatalf("expected full table of %d, got %d", LimiterMaxEntries, lim.Len())
	}
	// A very old entry was evicted and can be used again.
	first := netip.AddrFrom4([4]byte{10, 0, 0, 0})
	if ok, _ := lim.Check(first); !ok {
		t.Fatal("evicted entry still blocked")
	}
	now = now.Add(2 * time.Minute)
	for i := 0; i < 2000; i++ {
		ip := netip.AddrFrom4([4]byte{172, 16, byte(i >> 8), byte(i)})
		lim.RecordFailure(ip)
	}
	if lim.Len() > LimiterMaxEntries {
		t.Fatalf("limiter table exceeded bound after expiry: %d", lim.Len())
	}
}

func TestLimiterConcurrent(t *testing.T) {
	lim := NewLimiter(nil)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				ip := netip.AddrFrom4([4]byte{192, 0, 2, byte((g*31 + i) % 200)})
				lim.Check(ip)
				lim.RecordFailure(ip)
				if i%17 == 0 {
					lim.RecordSuccess(ip)
				}
			}
		}(g)
	}
	wg.Wait()
	if lim.Len() > LimiterMaxEntries {
		t.Fatalf("table exceeded bound: %d", lim.Len())
	}
}
