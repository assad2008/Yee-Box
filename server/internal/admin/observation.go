package admin

import (
	"strings"
	"time"

	"yeebox/server/internal/audit"
	"yeebox/server/internal/config"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/telemetry"
)

// CollectNow builds one consistent observation snapshot and feeds telemetry.
func (s *Server) CollectNow() {
	s.collectMu.Lock()
	defer s.collectMu.Unlock()
	now := s.now().UTC()
	obs := s.buildObservation(now)
	if err := s.recordTraffic(&obs); err != nil {
		s.log.Error("telemetry_write_failed", "error", err)
		s.telemetry.RaiseSecurityEvent("storage", "统计写入失败", now)
	}
}

func controlMap(s *Server) map[string]controlLite {
	out := map[string]controlLite{}
	if s.app == nil {
		return out
	}
	for _, c := range s.app.ControlSnapshots() {
		if c.Active {
			out[c.DeviceID] = controlLite{ControlID: c.ControlID, Paused: c.Paused, LastPing: c.LastPing, Firmware: c.Firmware}
		}
	}
	return out
}

type controlLite struct {
	ControlID string
	Paused    bool
	LastPing  time.Time
	Firmware  string
}

func (s *Server) everOnline(deviceID string) bool {
	if s.app == nil {
		return false
	}
	for _, h := range s.app.DeviceHistory(deviceID) {
		if h.Kind == "auth_ok" {
			return true
		}
	}
	return false
}

func expiryExpired(exp string, now time.Time) bool {
	if exp == "" {
		return false
	}
	t, err := policy.ParseTime(exp)
	return err == nil && !t.IsZero() && !now.Before(t)
}

func (s *Server) buildObservation(now time.Time) telemetry.Observation {
	p := s.store.Current()
	eng := s.store.Engine()
	obs := telemetry.Observation{At: now, MaxSessions: p.Node.MaxSessions, MaxQueued: p.Node.MaxQueued}
	controls := controlMap(s)
	obs.Devices = make([]telemetry.DeviceStatus, 0, len(p.Devices))
	for i := range p.Devices {
		d := &p.Devices[i]
		expired := expiryExpired(d.ExpiresAt, now)
		ctrl, online := controls[d.ID]
		activeEnabled := d.Enabled && !expired
		maint := len(eng.MaintenanceFor(d.ID, "", now)) > 0
		ds := telemetry.DeviceStatus{
			ID: d.ID, Name: d.DisplayName, GroupID: d.GroupID,
			Enabled: activeEnabled, Onboarded: online || s.everOnline(d.ID),
			Maintenance: maint, Online: online, Paused: online && ctrl.Paused,
			ExpiresAt: d.ExpiresAt,
		}
		obs.Devices = append(obs.Devices, ds)
		switch {
		case !activeEnabled:
			obs.Disabled++
		case ds.Paused:
			obs.Paused++
			obs.Online++
		case online:
			obs.Online++
		default:
			obs.Offline++
		}
		if d.ExpiresAt != "" {
			if t, err := policy.ParseTime(d.ExpiresAt); err == nil && !t.IsZero() {
				obs.Expiries = append(obs.Expiries, telemetry.ExpiryItem{Kind: "device", ID: d.ID, Name: d.DisplayName, ExpiresAt: t})
			}
		}
	}
	// Live session counts and rules.
	var rulesByKey map[string]ruleView
	if s.app != nil {
		q, pe, ac := s.app.SessionTotals()
		obs.Queued, obs.Pending, obs.Active = q, pe, ac
		rulesByKey = map[string]ruleView{}
		for _, rs := range s.app.RulesSnapshot() {
			rulesByKey[rs.DeviceID+"\x00"+rs.RuleID] = ruleView{Code: rs.Code, BoundPort: rs.BoundPort, Started: rs.ListenerStarted, RemotePort: rs.RemotePort}
		}
	}
	obs.Entries = make([]telemetry.EntryStatus, 0, len(p.Entries))
	for i := range p.Entries {
		e := &p.Entries[i]
		var rv ruleView
		hasRule := false
		if rulesByKey != nil {
			rv, hasRule = rulesByKey[e.DeviceID+"\x00"+e.RuleID]
		}
		listening := hasRule && rv.Code == "OK" && rv.Started && rv.BoundPort != nil && *rv.BoundPort == e.RemotePort
		_, online := controls[e.DeviceID]
		es := telemetry.EntryStatus{
			ID: e.ID, Name: e.Name, DeviceID: e.DeviceID, RuleID: e.RuleID, Port: e.RemotePort,
			Paused: e.Paused, Maintenance: len(eng.MaintenanceFor(e.DeviceID, e.ID, now)) > 0,
			DeviceOnline: online, Listening: listening, ResultCode: rv.Code,
		}
		if !hasRule {
			es.ResultCode = ""
		}
		obs.Entries = append(obs.Entries, es)
		if e.ExpiresAt != "" {
			if t, err := policy.ParseTime(e.ExpiresAt); err == nil && !t.IsZero() {
				obs.Expiries = append(obs.Expiries, telemetry.ExpiryItem{Kind: "entry", ID: e.ID, Name: e.Name, ExpiresAt: t})
			}
		}
	}
	// Certificates.
	if s.app != nil {
		if cfg := s.app.CurrentConfig(); cfg != nil && cfg.Certificate != nil && cfg.Certificate.Leaf != nil {
			obs.Expiries = append(obs.Expiries, telemetry.ExpiryItem{Kind: "access_cert", ID: "access", Name: "接入证书", ExpiresAt: cfg.Certificate.Leaf.NotAfter})
		}
	}
	if cert := s.cfg.CurrentCertificate(); cert != nil && cert.Leaf != nil {
		obs.Expiries = append(obs.Expiries, telemetry.ExpiryItem{Kind: "admin_cert", ID: "admin", Name: "管理证书", ExpiresAt: cert.Leaf.NotAfter})
	}
	// Resource percentages.
	used := obs.Active + obs.Pending + obs.Queued + len(controls)
	if s.app != nil {
		used += len(s.app.Listeners()) + s.app.DeviceHandshakeSlotsInUse()
	}
	sumRules := 0
	for i := range p.Devices {
		sumRules += p.Devices[i].MaxRules
	}
	obs.FDUsed = used
	obs.FDBudget = config.DescriptorBudget(len(p.Devices), sumRules, p.Node.MaxSessions, p.Node.MaxQueued) + 16
	if pct := diskUsagePct(s.cfg.StateDir); pct >= 0 {
		obs.StoragePct = pct
	}
	// Usage thresholds.
	obs.UsageDailyLimit = int64(p.Node.UsageAlertDailyGiB) << 30
	obs.UsageMonthlyLimit = int64(p.Node.UsageAlertMonthlyGiB) << 30
	if daily := s.telemetry.Traffic("24h", time.Time{}, time.Time{}, now); daily.Summary.HasSamples {
		obs.DailyUsageBytes = daily.Summary.BytesUp + daily.Summary.BytesDown
	}
	if monthly := s.telemetry.Traffic("30d", time.Time{}, time.Time{}, now); monthly.Summary.HasSamples {
		obs.MonthlyUsageBytes = monthly.Summary.BytesUp + monthly.Summary.BytesDown
	}
	return obs
}

type ruleView struct {
	Code       string
	BoundPort  *int
	Started    bool
	RemotePort int
}

// expireExpiredDevices applies compiled effective config when a device
// authorization crosses its expiry time, revoking its control and sessions.
func (s *Server) expireExpiredDevices() {
	p := s.store.Current()
	now := s.now()
	if s.app != nil {
		for _, ev := range s.app.MaintenanceTick(s.store, now) {
			if ev.Result == "held" {
				s.telemetry.RaiseSecurityEvent("maintenance:"+ev.ID, "维护超时，入口继续暂停。删除窗口可恢复", now)
			}
			_ = s.auditAppend(audit.Entry{Actor: "system", Role: "system", Action: "maintenance.timeout", Target: ev.ID, Result: ev.Result, TargetCount: ev.Count})
		}
	}
	var ids []string
	for i := range p.Devices {
		d := &p.Devices[i]
		if d.Enabled && d.ExpiresAt != "" && expiryExpired(d.ExpiresAt, now) {
			ids = append(ids, d.ID)
		}
	}
	sig := strings.Join(ids, ",")
	if sig == "" && s.expirySig == "" {
		return
	}
	if sig == s.expirySig {
		return
	}
	prev := s.expirySig
	s.expirySig = sig
	if sig == "" && prev == "" {
		return
	}
	if s.app == nil {
		return
	}
	eff, err := s.store.Effective(now)
	if err != nil {
		s.log.Error("expiry_compile_failed", "event", "expiry_compile_failed", "error", err.Error())
		return
	}
	if err := s.app.ApplyConfig(eff); err != nil {
		s.log.Error("expiry_apply_failed", "event", "expiry_apply_failed", "error", err.Error())
		return
	}
	if len(ids) > 0 {
		_, _ = s.audit.Append(audit.Entry{
			Actor: "system", Role: "system", Action: "system.authorization_expired",
			Target: strings.Join(ids, ","), Reason: "device authorization reached expiresAt",
			Result: "success", TargetCount: len(ids),
		})
	}
}
