package telemetry

import (
	"testing"
	"time"
)

func TestAlertLifecycleAckSilenceResolve(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	c := New(func() time.Time { return now })
	c.SetRules([]Rule{{
		ID: "offline", Name: "设备离线", Metric: "device_offline", Enabled: true,
		Severity: "critical", Scope: "node", DurationSec: 0, RecoverySec: 0, Channels: []string{"inapp"},
	}})
	obs := func(online bool) Observation {
		return Observation{
			At:      now,
			Devices: []DeviceStatus{{ID: "box-01", Name: "实验室", Enabled: true, Onboarded: true, Online: online}},
		}
	}
	c.Observe(obs(false))
	alerts := c.Alerts("firing", "", 10)
	if len(alerts) != 1 || alerts[0].Metric != "device_offline" {
		t.Fatalf("expected firing offline alert, got %+v", alerts)
	}
	id := alerts[0].ID
	// Same condition does not create duplicates.
	c.Observe(obs(false))
	if len(c.Alerts("", "", 10)) != 1 {
		t.Fatalf("duplicate alert created")
	}
	if _, err := c.Ack(id, "admin", now); err != nil {
		t.Fatal(err)
	}
	a, _ := c.AlertByID(id)
	if a.Status != "acknowledged" || a.AckBy != "admin" {
		t.Fatalf("ack failed: %+v", a)
	}
	// Recover.
	now = now.Add(5 * time.Second)
	c.Observe(obs(true))
	a, _ = c.AlertByID(id)
	if a.Status != "resolved" || a.ResolvedAt.IsZero() {
		t.Fatalf("alert not resolved: %+v", a)
	}
	deliveries := c.Deliveries(10)
	if len(deliveries) < 2 {
		t.Fatalf("expected firing+resolved deliveries, got %+v", deliveries)
	}
	// Trigger again, silence requires reason and future deadline.
	now = now.Add(5 * time.Second)
	c.Observe(obs(false))
	alerts = c.Alerts("firing", "", 10)
	if len(alerts) != 1 {
		t.Fatalf("expected new firing alert, got %+v", alerts)
	}
	id2 := alerts[0].ID
	if _, err := c.Silence(id2, "", now.Add(time.Hour), now); err == nil {
		t.Fatal("silence without reason must fail")
	}
	if _, err := c.Silence(id2, "maintenance", now.Add(-time.Minute), now); err == nil {
		t.Fatal("silence with past deadline must fail")
	}
	if _, err := c.Silence(id2, "maintenance", now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	a, _ = c.AlertByID(id2)
	if a.Status != "silenced" || a.SilenceReason != "maintenance" {
		t.Fatalf("silence state mismatch: %+v", a)
	}
	// Exceptionally, resolved alerts cannot be acknowledged twice.
	now = now.Add(5 * time.Second)
	c.Observe(obs(true))
	if _, err := c.Ack(id2, "admin", now); err == nil {
		t.Fatal("ack of resolved alert must fail")
	}
}

func TestTrafficSamplesRatesAndRollup(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	c := New(func() time.Time { return now })
	c.Observe(Observation{At: now, BytesUpTotal: 0, BytesDownTotal: 0})
	now = now.Add(5 * time.Second)
	c.Observe(Observation{At: now, Active: 2, BytesUpTotal: 1000, BytesDownTotal: 2000})
	res := c.Traffic("1h", time.Time{}, time.Time{}, now)
	if res.Summary.BytesUp != 1000 || res.Summary.BytesDown != 2000 {
		t.Fatalf("summary mismatch: %+v", res.Summary)
	}
	if res.Summary.PeakActive != 2 {
		t.Fatalf("peak active mismatch: %+v", res.Summary)
	}
	// 200 B/s up, 400 B/s down over 5 seconds.
	if got := res.Series[len(res.Series)-1].MaxRateUpBps; got != 200 {
		t.Fatalf("up rate=%v want 200", got)
	}
	if got := res.Series[len(res.Series)-1].MaxRateDownBps; got != 400 {
		t.Fatalf("down rate=%v want 400", got)
	}
	// Counter regression marks data gap rather than underflow.
	now = now.Add(5 * time.Second)
	c.Observe(Observation{At: now, BytesUpTotal: 10, BytesDownTotal: 3000})
	res = c.Traffic("1h", time.Time{}, time.Time{}, now)
	if !res.Summary.DataGap {
		t.Fatalf("expected data gap on counter regression: %+v", res.Summary)
	}
	if res.Summary.BytesUp != 1000 {
		t.Fatalf("counter regression must not subtract bytes: %+v", res.Summary)
	}
	// 24h query aggregates minute buckets.
	res24 := c.Traffic("24h", time.Time{}, time.Time{}, now)
	if res24.Summary.BytesDown != 3000 || len(res24.Series) == 0 {
		t.Fatalf("24h rollup mismatch: %+v series=%d", res24.Summary, len(res24.Series))
	}
}

func TestUsageAlertAndSecurityEvent(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	c := New(func() time.Time { return now })
	c.SetRules([]Rule{
		{ID: "usage", Name: "用量", Metric: "usage_collect", Enabled: true, Severity: "warning", Scope: "node", DurationSec: 0, Channels: []string{"inapp"}},
		{ID: "sec", Name: "安全", Metric: "security_event", Enabled: true, Severity: "critical", Scope: "node", DurationSec: 0, Channels: []string{"inapp"}},
	})
	c.Observe(Observation{At: now, UsageDailyLimit: 1000, DailyUsageBytes: 1500})
	alerts := c.Alerts("", "", 10)
	found := false
	for _, a := range alerts {
		if a.Metric == "usage_collect" {
			found = true
		}
	}
	if !found {
		t.Fatalf("usage alert not raised: %+v", alerts)
	}
	c.RaiseSecurityEvent("audit", "审计写入失败", now)
	secAlerts := c.Alerts("", "", 10)
	secFound := false
	for _, a := range secAlerts {
		if a.Metric == "security_event" && a.Status == "acknowledged" {
			secFound = true
		}
	}
	if !secFound {
		t.Fatalf("security event not raised as acknowledged: %+v", secAlerts)
	}
	// Dedup: repeated security event updates instead of duplicating.
	before := len(secAlerts)
	c.RaiseSecurityEvent("audit", "审计写入失败2", now.Add(time.Second))
	if got := len(c.Alerts("", "", 10)); got != before {
		t.Fatalf("security event duplicated: before=%d after=%d", before, got)
	}
}
