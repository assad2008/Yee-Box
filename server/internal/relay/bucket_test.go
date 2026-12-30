package relay

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestNewBucketMath(t *testing.T) {
	if NewBucket(0, nil) != nil {
		t.Fatal("kbps 0 must be unlimited (nil bucket)")
	}
	b := NewBucket(64, nil)
	if b.Rate() != 8000 {
		t.Fatalf("64 kbps rate = %v B/s, want 8000", b.Rate())
	}
	if b.Burst() != 8000 {
		t.Fatalf("64 kbps burst = %v, want 8000", b.Burst())
	}
	// Small rate: burst floor of 4096 bytes.
	b = NewBucket(8, nil)
	if b.Rate() != 1000 || b.Burst() != 4096 {
		t.Fatalf("8 kbps rate=%v burst=%v, want 1000/4096", b.Rate(), b.Burst())
	}
	// Maximum rate: 100000 kbps = 12,500,000 B/s, burst = 1 second quota.
	b = NewBucket(100000, nil)
	if b.Rate() != 12500000 || b.Burst() != 12500000 {
		t.Fatalf("100000 kbps rate=%v burst=%v", b.Rate(), b.Burst())
	}
	if b.tokens != b.burst {
		t.Fatalf("bucket must start full: %v != %v", b.tokens, b.burst)
	}
}

func TestBucketRefillWithFakeClock(t *testing.T) {
	now := time.Unix(1000, 0)
	b := NewBucket(64, func() time.Time { return now }) // 8000 B/s, burst 8000
	ctx := context.Background()
	if err := WaitBoth(ctx, b, nil, 5000); err != nil {
		t.Fatal(err)
	}
	if b.tokens != 3000 {
		t.Fatalf("tokens after 5000 = %v, want 3000", b.tokens)
	}
	// 250ms at 8000 B/s = 2000 bytes.
	now = now.Add(250 * time.Millisecond)
	if err := WaitBoth(ctx, b, nil, 5000); err != nil {
		t.Fatal(err)
	}
	if b.tokens != 0 {
		t.Fatalf("tokens after refill+spend = %v, want 0", b.tokens)
	}
	// Long idle caps at burst, never exceeds it.
	now = now.Add(10 * time.Second)
	b.mu.Lock()
	b.refillLocked()
	tokens := b.tokens
	b.mu.Unlock()
	if tokens != b.burst {
		t.Fatalf("refill cap = %v, want burst %v", tokens, b.burst)
	}
	// Even more elapsed time does not grow past burst.
	now = now.Add(time.Hour)
	b.mu.Lock()
	b.refillLocked()
	tokens = b.tokens
	b.mu.Unlock()
	if tokens != b.burst {
		t.Fatalf("refill over burst: %v", tokens)
	}
	// Burst floor bucket (8 kbps -> 4096 burst, 1000 B/s).
	now = time.Unix(2000, 0)
	small := NewBucket(8, func() time.Time { return now })
	if err := WaitBoth(ctx, small, nil, 4096); err != nil {
		t.Fatal(err)
	}
	if small.tokens != 0 {
		t.Fatalf("small bucket tokens = %v", small.tokens)
	}
	now = now.Add(1096 * time.Millisecond) // 1096 bytes
	if err := WaitBoth(ctx, small, nil, 1096); err != nil {
		t.Fatal(err)
	}
	if small.tokens != 0 {
		t.Fatalf("small bucket tokens after exact refill = %v", small.tokens)
	}
}

func TestBucketWaitBlocksUntilRefill(t *testing.T) {
	b := NewBucket(64, nil) // 8000 B/s, burst 8000
	ctx := context.Background()
	if err := WaitBoth(ctx, b, nil, 8000); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	// 800 bytes at 8000 B/s = 100ms.
	if err := WaitBoth(ctx, b, nil, 800); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if elapsed < 80*time.Millisecond {
		t.Fatalf("wait returned too early: %v", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("wait took too long: %v", elapsed)
	}
}

func TestBucketWaitCancellation(t *testing.T) {
	b := NewBucket(64, nil)
	ctx := context.Background()
	if err := WaitBoth(ctx, b, nil, 8000); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := WaitBoth(cctx, b, nil, 8000) // would need 1s
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("cancellation took too long: %v", time.Since(start))
	}
	// Explicit cancel.
	cctx2, cancel2 := context.WithCancel(ctx)
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel2()
	}()
	if err := WaitBoth(cctx2, nil, b, 8000); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected Canceled, got %v", err)
	}
}

func TestBucketBothLayersGrantAtomically(t *testing.T) {
	now := time.Unix(3000, 0)
	clock := func() time.Time { return now }
	device := NewBucket(64, clock) // burst 8000
	rule := NewBucket(8, clock)    // burst 4096, 1000 B/s
	// Exhaust rule bucket, leave device untouched by direct white-box setup.
	rule.mu.Lock()
	rule.tokens = 0
	rule.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	err := WaitBoth(ctx, device, rule, 1000)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation while waiting for rule layer, got %v", err)
	}
	// Device tokens must not have been partially deducted.
	device.mu.Lock()
	dt := device.tokens
	device.mu.Unlock()
	if dt != 8000 {
		t.Fatalf("device tokens partially deducted while rule layer could not grant: %v", dt)
	}
	// Nothing was deducted from rule either (fake clock frozen; no refill).
	rule.mu.Lock()
	rt := rule.tokens
	rule.mu.Unlock()
	if rt != 0 {
		t.Fatalf("rule tokens deducted on failed grant: %v", rt)
	}

	// Now make both layers able to grant and ensure both are deducted.
	rule.mu.Lock()
	rule.tokens = 4096
	rule.mu.Unlock()
	if err := WaitBoth(context.Background(), device, rule, 1000); err != nil {
		t.Fatal(err)
	}
	device.mu.Lock()
	dt = device.tokens
	device.mu.Unlock()
	rule.mu.Lock()
	rt = rule.tokens
	rule.mu.Unlock()
	if dt != 7000 || rt != 3096 {
		t.Fatalf("deduction mismatch: device=%v rule=%v, want 7000/3096", dt, rt)
	}
}

func TestBucketSharedAcrossBothDirections(t *testing.T) {
	// One device bucket and one rule bucket are shared by all sessions and
	// both directions.
	device := NewBucket(64, nil) // 8000 B/s, burst 8000
	rule := NewBucket(100000, nil)
	ctx := context.Background()
	// Drain the shared device bucket through 8 "directions"/sessions.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := WaitBoth(ctx, device, rule, 1000); err != nil {
				t.Errorf("wait: %v", err)
			}
		}()
	}
	wg.Wait()
	device.mu.Lock()
	left := device.tokens
	device.mu.Unlock()
	if left > 0.001 {
		t.Fatalf("device bucket should be drained after 8000 bytes, left %v", left)
	}
	// Two concurrent transfers of 800 bytes each need 1600 bytes -> 200ms.
	start := time.Now()
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := WaitBoth(ctx, device, rule, 800); err != nil {
				t.Errorf("wait: %v", err)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	if elapsed < 160*time.Millisecond {
		t.Fatalf("shared bucket refilled too fast: %v", elapsed)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("shared bucket wait too slow: %v", elapsed)
	}
}

func TestWaitBothUnlimited(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// No buckets: nothing to wait for, but respect an already-canceled context.
	if err := WaitBoth(ctx, nil, nil, 100); !errors.Is(err, context.Canceled) {
		t.Fatalf("nil buckets with canceled ctx: %v", err)
	}
	if err := WaitBoth(context.Background(), nil, nil, 100); err != nil {
		t.Fatalf("nil buckets: %v", err)
	}
	if err := WaitBoth(context.Background(), nil, nil, 0); err != nil {
		t.Fatalf("zero bytes: %v", err)
	}
	// Nil context with real buckets works.
	b := NewBucket(100000, nil)
	if err := WaitBoth(nil, b, nil, 100); err != nil {
		t.Fatalf("nil ctx wait: %v", err)
	}
}
