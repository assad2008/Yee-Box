// Package relay implements bidirectional YB/1 data forwarding and the shared
// token buckets used for device-level and rule-level bandwidth limiting.
package relay

import (
	"context"
	"math"
	"sync"
	"time"
)

// Bucket is a bidirectional shared token bucket. Rate is bandwidthKbps *
// 1000 / 8 bytes per second; burst is one second of quota but at least 4096
// bytes. A nil *Bucket means unlimited.
type Bucket struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	burst  float64 // bytes
	tokens float64
	last   time.Time
	now    func() time.Time
}

// NewBucket creates a token bucket for bandwidthKbps. It returns nil when
// kbps == 0 (unlimited). now may be nil to use time.Now.
func NewBucket(kbps int, now func() time.Time) *Bucket {
	if kbps <= 0 {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	rate := float64(kbps) * 1000 / 8
	burst := math.Max(rate, 4096)
	return &Bucket{
		rate:   rate,
		burst:  burst,
		tokens: burst,
		last:   now(),
		now:    now,
	}
}

// Adjustable buckets keep a stable address even when initially unlimited.
func NewAdjustable(kbps int, now func() time.Time) *Bucket {
	if now == nil {
		now = time.Now
	}
	b := &Bucket{now: now}
	b.SetRate(kbps)
	return b
}

func (b *Bucket) SetRate(kbps int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rate := float64(kbps) * 1000 / 8
	if b.rate == rate {
		return
	}
	b.refillLocked()
	burst := math.Max(4096, rate)
	if b.rate == 0 {
		b.tokens = burst
	}
	b.rate = rate
	b.burst = burst
	b.tokens = math.Min(b.tokens, burst)
}

// Rate returns the configured refill rate in bytes per second.
func (b *Bucket) Rate() float64 { b.mu.Lock(); defer b.mu.Unlock(); return b.rate }

// Burst returns the bucket burst size in bytes.
func (b *Bucket) Burst() float64 { b.mu.Lock(); defer b.mu.Unlock(); return b.burst }

// refillLocked adds tokens for elapsed time, capped at burst. Caller holds mu.
func (b *Bucket) refillLocked() {
	now := b.now()
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(b.burst, b.tokens+elapsed*b.rate)
		b.last = now
	} else if elapsed < 0 {
		b.last = now
	}
}

// waitLocked returns how long until tokens reaches n. Caller holds mu and has
// already refilled.
func (b *Bucket) waitLocked(n float64) time.Duration {
	if b.rate == 0 || b.tokens >= n {
		return 0
	}
	secs := (n - b.tokens) / b.rate
	if secs <= 0 {
		return 0
	}
	return time.Duration(math.Ceil(secs * float64(time.Second)))
}

// WaitBoth waits until both buckets (device then rule; either may be nil) can
// grant n bytes simultaneously, then deducts n from both atomically. Waiting
// happens outside all locks and is cancellable via ctx. Tokens are never
// partially deducted if one layer cannot grant.
func WaitBoth(ctx context.Context, device, rule *Bucket, n int) error {
	if n <= 0 {
		return nil
	}
	if device == nil && rule == nil {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
		}
		return nil
	}
	need := float64(n)
	for {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
		}
		// Consistent lock order: device bucket first, then rule bucket.
		if device != nil {
			device.mu.Lock()
		}
		if rule != nil {
			rule.mu.Lock()
		}
		var waitDevice, waitRule time.Duration
		if device != nil {
			device.refillLocked()
			waitDevice = device.waitLocked(need)
		}
		if rule != nil && rule.rate > 0 {
			rule.refillLocked()
			waitRule = rule.waitLocked(need)
		}
		okDevice := device == nil || waitDevice == 0
		okRule := rule == nil || waitRule == 0
		if okDevice && okRule {
			if device != nil {
				device.tokens -= need
			}
			if rule != nil && rule.rate > 0 {
				rule.tokens -= need
			}
			if rule != nil {
				rule.mu.Unlock()
			}
			if device != nil {
				device.mu.Unlock()
			}
			return nil
		}
		if rule != nil {
			rule.mu.Unlock()
		}
		if device != nil {
			device.mu.Unlock()
		}
		wait := waitDevice
		if waitRule > wait {
			wait = waitRule
		}
		if wait <= 0 {
			wait = time.Millisecond
		}
		// Small margin so the timer does not fire just before the refill is
		// visible under coarse clocks.
		wait += 100 * time.Microsecond
		timer := time.NewTimer(wait)
		if ctx == nil {
			<-timer.C
			continue
		}
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}
