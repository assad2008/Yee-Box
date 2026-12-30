package device

import (
	"log/slog"
	"testing"
	"time"
)

func TestHeartbeatThresholdsSplitLegacyAndDomain(t *testing.T) {
	base := time.Unix(1000, 0)
	now := base
	nowFn := func() time.Time { return now }
	m := NewManager(&fakeProvider{}, newFakeHooks(), Options{Now: nowFn, Logger: slog.New(slog.DiscardHandler)})
	if m.opts.PauseAfter != 30*time.Second || m.opts.DeadAfter != 45*time.Second {
		t.Fatalf("legacy defaults: %s/%s", m.opts.PauseAfter, m.opts.DeadAfter)
	}
	if m.opts.DomainPauseAfter != 60*time.Second || m.opts.DomainDeadAfter != 90*time.Second {
		t.Fatalf("domain defaults: %s/%s", m.opts.DomainPauseAfter, m.opts.DomainDeadAfter)
	}
	domain := &Control{mgr: m, pauseAfter: m.opts.DomainPauseAfter, deadAfter: m.opts.DomainDeadAfter, lastPing: base}
	for _, tc := range []struct {
		at     time.Duration
		paused bool
		admit  bool
		alive  bool
	}{
		{0, false, true, true},
		{30 * time.Second, false, true, true},
		{59 * time.Second, false, true, true},
		{60 * time.Second, true, false, true},
		{89 * time.Second, true, false, true},
		{90 * time.Second, true, false, false},
	} {
		now = base.Add(tc.at)
		if got := domain.Paused(); got != tc.paused {
			t.Fatalf("domain at %s Paused=%v want %v", tc.at, got, tc.paused)
		}
		if got := domain.AdmissionAllowed(); got != tc.admit {
			t.Fatalf("domain at %s AdmissionAllowed=%v want %v", tc.at, got, tc.admit)
		}
		if got := domain.healthyAt(now); got != tc.alive {
			t.Fatalf("domain at %s healthyAt=%v want %v", tc.at, got, tc.alive)
		}
	}
	legacy := &Control{mgr: m, pauseAfter: m.opts.PauseAfter, deadAfter: m.opts.DeadAfter, lastPing: base}
	for _, tc := range []struct {
		at     time.Duration
		paused bool
		alive  bool
	}{
		{29 * time.Second, false, true},
		{30 * time.Second, true, true},
		{44 * time.Second, true, true},
		{45 * time.Second, true, false},
	} {
		now = base.Add(tc.at)
		if got := legacy.Paused(); got != tc.paused {
			t.Fatalf("legacy at %s Paused=%v want %v", tc.at, got, tc.paused)
		}
		if got := legacy.healthyAt(now); got != tc.alive {
			t.Fatalf("legacy at %s healthyAt=%v want %v", tc.at, got, tc.alive)
		}
	}
}
