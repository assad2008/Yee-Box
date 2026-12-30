package app

import (
	"sort"
	"time"

	"yeebox/server/internal/device"
	"yeebox/server/internal/listener"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/session"
)

// ControlSnapshot is a serialisable view of one online control generation.
// TokenHash is server-internal and must never be sent to a browser.
type ControlSnapshot struct {
	DeviceID         string
	InternalID       string
	ReportedDeviceID string
	DomainMode       bool
	ControlID        string
	TokenHash        string
	PeerIP           string
	Firmware         string
	Capacity         protocol.Capacity
	Limits           protocol.Limits
	CreatedAt        time.Time
	LastPing         time.Time
	Paused           bool
	Active           bool
}

// ControlSnapshots returns current control generations sorted by device id.
func (a *App) ControlSnapshots() []ControlSnapshot {
	ctrls := a.devices.Controls()
	out := make([]ControlSnapshot, 0, len(ctrls))
	for _, c := range ctrls {
		out = append(out, ControlSnapshot{
			DeviceID: c.DeviceID(), InternalID: c.InternalID(), ReportedDeviceID: c.ReportedDeviceID(),
			DomainMode: c.DomainMode(), ControlID: c.ControlID(), TokenHash: c.TokenHash(),
			PeerIP: c.RemoteIP().String(), Firmware: c.Firmware(), Capacity: c.Capacity(),
			Limits: c.Limits(), CreatedAt: c.CreatedAt(), LastPing: c.LastPing(),
			Paused: c.Paused(), Active: c.Active(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out
}

// RuleSnapshot is the last accepted RULE_SYNC view for one rule, including
// failed rules and listener state.
type RuleSnapshot struct {
	ControlID         string
	DeviceID          string
	RuleID            string
	Gen               uint32
	Rev               uint32
	Domain            bool
	ServiceType       string
	Subdomain         string
	TLSName           string
	PublicHost        *string
	RemotePort        int
	AllowedSources    []string
	MaxSessions       int
	IdleTimeoutSec    int
	BandwidthKbps     int
	Code              string
	BoundPort         *int
	ListenerInstance  uint64
	ListenerStarted   bool
	ListenerStartedAt time.Time
	UpdatedAt         time.Time
}

// RulesSnapshot returns all rules from accepted snapshots across controls.
func (a *App) RulesSnapshot() []RuleSnapshot {
	a.routerMu.Lock()
	out := make([]RuleSnapshot, 0)
	for _, snap := range a.snaps {
		if snap == nil || !snap.have {
			continue
		}
		for _, id := range snap.order {
			e := snap.entries[id]
			if e == nil {
				continue
			}
			rs := RuleSnapshot{
				DeviceID: e.deviceID, RuleID: e.desc.ID, Gen: e.desc.Gen, Rev: snap.lastRev,
				Domain:         e.desc.IsDomain(),
				ServiceType:    e.desc.ServiceType,
				Subdomain:      e.desc.Subdomain,
				TLSName:        e.desc.TLSName,
				RemotePort:     e.desc.RemotePort,
				AllowedSources: append([]string(nil), e.desc.AllowedSources...),
				MaxSessions:    e.desc.MaxSessions, IdleTimeoutSec: e.desc.IdleTimeoutSec,
				BandwidthKbps: e.desc.BandwidthKbps, Code: e.result.Code,
				UpdatedAt: snap.updatedAt,
			}
			if e.control != nil {
				rs.ControlID = e.control.ControlID()
			}
			if e.result.BoundPort != nil {
				p := *e.result.BoundPort
				rs.BoundPort = &p
			}
			if e.result.PublicHost != nil {
				ph := *e.result.PublicHost
				rs.PublicHost = &ph
				if e.rt != nil && e.rt.Label() != "" {
					rs.Subdomain = e.rt.Label()
				}
			}
			if e.lst != nil {
				rs.ListenerInstance = e.lst.Instance()
				rs.ListenerStarted = e.lst.Started()
				rs.ListenerStartedAt = e.lst.StartedAt()
			}
			out = append(out, rs)
		}
	}
	a.routerMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeviceID != out[j].DeviceID {
			return out[i].DeviceID < out[j].DeviceID
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// Listeners returns the current business listener snapshot.
func (a *App) Listeners() []listener.Info { return a.listeners.Snapshot() }

// DeviceHistory returns lifecycle history for a device.
func (a *App) DeviceHistory(deviceID string) []device.HistoryEvent {
	return a.devices.DeviceHistory(deviceID)
}

// RecentDeviceHistory returns history merged across devices newest first.
func (a *App) RecentDeviceHistory(limit int) []device.HistoryEvent {
	out := []device.HistoryEvent{}
	for _, c := range a.ControlSnapshots() {
		out = append(out, a.devices.DeviceHistory(c.DeviceID)...)
	}
	// Include devices that are currently offline by scanning host config.
	if cfg := a.cfg.Load(); cfg != nil {
		seen := map[string]struct{}{}
		for _, h := range out {
			seen[h.DeviceID] = struct{}{}
		}
		for _, d := range cfg.Devices {
			if _, ok := seen[d.ID]; ok {
				continue
			}
			out = append(out, a.devices.DeviceHistory(d.ID)...)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// DisconnectControl ends the current control generation for a device.
func (a *App) DisconnectControl(deviceID, reason string) bool {
	c := a.devices.ControlByDevice(deviceID)
	if c == nil {
		return false
	}
	c.Shutdown(reason)
	return true
}

// LiveSessions returns queued and live session snapshots.
func (a *App) LiveSessions() []session.SessionInfo { return a.sessions.LiveSessions() }

// LiveSession returns one live queued/session snapshot.
func (a *App) LiveSession(ref string) (session.SessionInfo, bool) {
	return a.sessions.LiveSession(ref)
}

// ConnectionHistory returns recently closed connections.
func (a *App) ConnectionHistory(limit int) []session.HistoryEntry {
	return a.sessions.ConnectionHistory(limit)
}

// DisconnectConnection cancels a queued connection or closes a session.
func (a *App) DisconnectConnection(ref, code string) (string, error) {
	return a.sessions.DisconnectConnection(ref, code)
}

// DisconnectDevice closes all connections of a device.
func (a *App) DisconnectDevice(deviceID, code string) []string {
	return a.sessions.DisconnectDevice(deviceID, code)
}

// SessionTotals returns node-wide queued/pending/active counts.
func (a *App) SessionTotals() (queued, pending, active int) { return a.sessions.Totals() }

// TrafficTotals returns current live session byte counters.
func (a *App) TrafficTotals() (bytesUp, bytesDown int64, active int) {
	return a.sessions.TrafficTotals()
}
func (a *App) AccountingSnapshot(after uint64) ([]session.SessionInfo, []session.HistoryEntry, uint64, bool) {
	return a.sessions.AccountingSnapshot(after)
}
