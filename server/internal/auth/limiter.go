package auth

import (
	"net/netip"
	"sync"
	"time"
)

const (
	// LimiterMaxFailures is the number of failed authentications per source
	// allowed in one window before a cooldown starts.
	LimiterMaxFailures = 30
	// LimiterWindow is the failure counting window.
	LimiterWindow = time.Minute
	// LimiterCooldown is how long a source is blocked after hitting the limit.
	LimiterCooldown = 60 * time.Second
	// LimiterMaxEntries bounds the limiter table size.
	LimiterMaxEntries = 1024
)

type limiterEntry struct {
	windowStart   time.Time
	lastSeen      time.Time
	cooldownUntil time.Time
	failures      int
}

// Limiter tracks authentication failures per source IP. After 30 failures
// within a minute the source enters a 60 second cooldown. The table is bounded
// to 1024 entries with expired/oldest eviction.
type Limiter struct {
	mu         sync.Mutex
	now        func() time.Time
	entries    map[netip.Addr]*limiterEntry
	maxFail    int
	window     time.Duration
	cooldown   time.Duration
	maxEntries int
}

// NewLimiter returns a limiter; now may be nil to use time.Now.
func NewLimiter(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		now:        now,
		entries:    make(map[netip.Addr]*limiterEntry),
		maxFail:    LimiterMaxFailures,
		window:     LimiterWindow,
		cooldown:   LimiterCooldown,
		maxEntries: LimiterMaxEntries,
	}
}

func normIP(ip netip.Addr) netip.Addr {
	return ip.Unmap()
}

// Check reports whether ip may currently attempt authentication. When blocked
// it also returns the remaining cooldown.
func (l *Limiter) Check(ip netip.Addr) (allowed bool, retryAfter time.Duration) {
	key := normIP(ip)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	if e == nil {
		return true, 0
	}
	if !e.cooldownUntil.IsZero() {
		if now.Before(e.cooldownUntil) {
			return false, e.cooldownUntil.Sub(now)
		}
		// Cooldown finished: start from a clean slate.
		e.cooldownUntil = time.Time{}
		e.failures = 0
		e.windowStart = now
		return true, 0
	}
	if !e.windowStart.IsZero() && now.Sub(e.windowStart) >= l.window {
		e.failures = 0
		e.windowStart = now
	}
	return true, 0
}

// RecordFailure records one failed authentication from ip. Reaching the
// failure limit starts a cooldown.
func (l *Limiter) RecordFailure(ip netip.Addr) {
	key := normIP(ip)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	if e == nil {
		if len(l.entries) >= l.maxEntries {
			l.evictLocked(now)
		}
		e = &limiterEntry{windowStart: now}
		l.entries[key] = e
	}
	e.lastSeen = now
	if !e.cooldownUntil.IsZero() {
		if now.Before(e.cooldownUntil) {
			return
		}
		e.cooldownUntil = time.Time{}
		e.failures = 0
		e.windowStart = now
	}
	if e.windowStart.IsZero() || now.Sub(e.windowStart) >= l.window {
		e.windowStart = now
		e.failures = 0
	}
	e.failures++
	if e.failures >= l.maxFail {
		e.failures = 0
		e.windowStart = now
		e.cooldownUntil = now.Add(l.cooldown)
	}
}

// RecordSuccess clears the failure record for ip.
func (l *Limiter) RecordSuccess(ip netip.Addr) {
	key := normIP(ip)
	l.mu.Lock()
	delete(l.entries, key)
	l.mu.Unlock()
}

// Len returns the number of tracked entries (bounded by LimiterMaxEntries).
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

func (l *Limiter) evictLocked(now time.Time) {
	// Prefer removing entries that are no longer useful (expired window and no
	// active cooldown).
	for k, e := range l.entries {
		if !e.cooldownUntil.IsZero() && now.Before(e.cooldownUntil) {
			continue
		}
		if now.Sub(e.windowStart) >= l.window && now.Sub(e.lastSeen) >= l.window {
			delete(l.entries, k)
		}
	}
	if len(l.entries) < l.maxEntries {
		return
	}
	// Still full: evict the least recently seen entry.
	var oldestKey netip.Addr
	var oldest time.Time
	first := true
	for k, e := range l.entries {
		if first || e.lastSeen.Before(oldest) {
			oldestKey = k
			oldest = e.lastSeen
			first = false
		}
	}
	if !first {
		delete(l.entries, oldestKey)
	}
}
