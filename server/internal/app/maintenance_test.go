package app

import (
	"net/netip"
	"testing"
	"time"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
)

func TestSQLiteDrainDecision(t *testing.T) {
	for _, mode := range []string{"continue_paused", "force_close"} {
		t.Run(mode, func(t *testing.T) {
			ports := freePorts(t, 1)
			port := ports[0]
			spec := defaultSpec()
			spec.PortRanges = singlePortRanges(ports)
			spec.MaxRules = 1
			env := newTestEnv(t, spec, nil)
			dev := env.newMockDevice()
			dev.authOK("box-01", env.token, protocol.Capacity{MaxRules: 4, MaxSessions: 4, MaxPending: 2})
			r := standardRule("r1", 1, port, nil, 2)
			dev.mustRuleSync(1, []protocol.Rule{r})
			c := dialPublic(t, port)
			defer c.Close()
			data, _ := bindForOpen(t, env, readOpen(t, dev, time.Second), 1)
			defer data.Close()
			now := time.Now()
			host := env.app.CurrentConfig()
			p := policy.FromHost(host)
			p.Entries = []policy.Entry{{ID: "entry-1", Name: "test", DeviceID: "box-01", RuleID: "r1", RemotePort: port, AllowedSources: spec.SourceCidrs, SessionCap: 1, BandwidthCap: 64}}
			p.Maintenance = []policy.Maintenance{{ID: "mnt-1", Scope: "entry", Target: "entry-1", StartsAt: policy.FormatTime(now.Add(-time.Minute)), EndsAt: policy.FormatTime(now.Add(time.Minute)), Reason: "test", Drain: true, TimeoutPolicy: mode}}
			dir := t.TempDir()
			st, err := policy.Init(dir, host, p)
			if err != nil {
				t.Fatal(err)
			}
			env.app.SetPolicyEngine(st.Engine())
			if n, b := ruleCaps(st.Engine(), "box-01", r); n != 1 || b != 64 {
				t.Fatal("entry limits", n, b)
			}
			if events := env.app.MaintenanceTick(st, now); len(events) != 0 {
				t.Fatal("ended early")
			}
			after := now.Add(2 * time.Minute)
			events := env.app.MaintenanceTick(st, after)
			if len(events) != 1 || events[0].Count != 1 {
				t.Fatalf("events %+v", events)
			}
			if len(env.app.MaintenanceTick(st, after)) != 0 {
				t.Fatal("repeated timeout")
			}
			fresh, err := policy.Open(dir, host)
			if err != nil {
				t.Fatal(err)
			}
			allowed, _ := fresh.Engine().CheckAdmission("box-01", "r1", port, netip.MustParseAddr("127.0.0.1"), after)
			if mode == "force_close" {
				if !allowed || env.app.ActiveSessions() != 0 {
					t.Fatal("force close failed")
				}
			} else if allowed || env.app.ActiveSessions() != 1 {
				t.Fatal("hold not durable")
			}
		})
	}
}
