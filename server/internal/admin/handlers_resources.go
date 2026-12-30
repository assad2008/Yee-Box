package admin

import (
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"yeebox/server/internal/audit"
	"yeebox/server/internal/device"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/telemetry"
)

func (s *Server) deviceBinding(d *policy.Device) (policy.Binding, bool) {
	if d == nil {
		return policy.Binding{}, false
	}
	if s.app != nil {
		if b, ok, err := s.app.DeviceBinding(d.InternalID); err == nil && ok {
			return b, true
		}
	}
	if s.store != nil && !s.store.Ephemeral() {
		if b, ok, err := s.store.BindingByInternal(d.InternalID); err == nil && ok {
			return b, true
		}
	}
	return policy.Binding{}, false
}

func (s *Server) deviceLastReported(d *policy.Device, binding policy.Binding, ctrl *controlView) time.Time {
	var latest time.Time
	if t, err := policy.ParseTime(binding.LastReportedAt); err == nil {
		latest = t
	}
	if s.app != nil {
		if t, ok := s.app.LastReported(d.InternalID); ok && t.After(latest) {
			latest = t
		}
	}
	if ctrl != nil && ctrl.LastPing.After(latest) {
		latest = ctrl.LastPing
	}
	return latest
}

func (s *Server) deviceView(acc Account, p *policy.Policy, d *policy.Device, ctrl *controlView, history []device.HistoryEvent, rules map[string]ruleView, live []liveSessionLite, now time.Time) map[string]any {
	authStatus := authStatusOf(d, now)
	binding, bound := s.deviceBinding(d)
	var lastReported time.Time
	if bound || ctrl != nil {
		lastReported = s.deviceLastReported(d, binding, ctrl)
	}
	cs := deviceControlState(d, ctrl, bound, now)
	slots := deviceSlotUsage(d, ctrl)
	entryCount, listening, failed := 0, 0, 0
	seenMsgs := 0
	observedRules := 0
	unregistered := 0
	domain := d.IsDomain()
	if !domain {
		for i := range p.Entries {
			e := &p.Entries[i]
			if e.DeviceID != d.ID {
				continue
			}
			entryCount++
			rv, has := rules[e.DeviceID+"\x00"+e.RuleID]
			if has {
				seenMsgs++
				if rv.Code == "OK" && rv.Started && rv.BoundPort != nil && *rv.BoundPort == e.RemotePort {
					listening++
				}
			}
		}
	}
	for k, rv := range rules {
		if !strings.HasPrefix(k, d.ID+"\x00") {
			continue
		}
		observedRules++
		ruleID := strings.TrimPrefix(k, d.ID+"\x00")
		if rv.Code != "" && rv.Code != "OK" {
			failed++
		}
		if domain {
			continue
		}
		found := false
		for i := range p.Entries {
			if p.Entries[i].DeviceID == d.ID && p.Entries[i].RuleID == ruleID {
				found = true
				break
			}
		}
		if !found {
			unregistered++
		}
	}
	business := "waiting_sync"
	maint := false
	if s.store != nil {
		if len(s.store.Engine().MaintenanceFor(d.ID, "", now)) > 0 {
			maint = true
		}
	}
	if domain {
		okCount := observedRules - failed
		switch {
		case maint:
			business = "maintenance"
		case observedRules == 0:
			business = "waiting_sync"
		case okCount == 0:
			business = "all_failure"
		case failed > 0:
			business = "partial_failure"
		default:
			business = "normal"
		}
	} else {
		switch {
		case maint:
			business = "maintenance"
		case failed > 0 && listening == 0:
			business = "all_failure"
		case failed > 0:
			business = "partial_failure"
		case entryCount > 0 && listening == entryCount:
			business = "normal"
		case observedRules == 0:
			if entryCount == 0 && ctrl != nil {
				business = "empty_snapshot"
			} else {
				business = "waiting_sync"
			}
		case entryCount == 0 && observedRules > 0:
			business = "unregistered_rules"
		case entryCount > 0 && seenMsgs == 0:
			business = "waiting_sync"
		default:
			business = "waiting_sync"
		}
	}
	activeSessions, queued := 0, 0
	for _, ls := range live {
		if ls.DeviceID != d.ID {
			continue
		}
		if ls.State == "queued" {
			queued++
		} else {
			activeSessions++
		}
	}
	lastClosed := lastEventOf(history, "control_closed")
	lastAuth := lastEventOf(history, "auth_ok")
	lastHB := lastReported
	if lastHB.IsZero() && !d.IsDomain() {
		if ctrl != nil {
			lastHB = ctrl.LastPing
		} else if lastAuth != nil {
			lastHB = lastAuth.At
		}
	}
	var firmware string
	if ctrl != nil {
		firmware = ctrl.Firmware
	} else if lastAuth != nil {
		firmware = lastAuth.Firmware
	}
	groupName := ""
	if g := p.GroupByID(d.GroupID); g != nil {
		groupName = g.Name
	}
	mode := d.Mode
	if mode == "" {
		mode = policy.DeviceModeLegacy
	}
	ruleCount := observedRules
	if !d.IsDomain() && entryCount > ruleCount {
		ruleCount = entryCount
	}
	row := map[string]any{
		"id": d.ID, "displayName": d.DisplayName, "groupId": d.GroupID, "groupName": groupName,
		"internalId": d.InternalID, "mode": mode,
		"deviceId": binding.DeviceID, "boundAt": binding.BoundAt,
		"lastReportedAt": fmtTime(lastReported), "onlineState": cs,
		"tags": d.Tags, "purpose": d.Purpose, "enabled": d.Enabled,
		"expiresAt": d.ExpiresAt, "registeredOnly": d.RegisteredOnly,
		"portRanges": d.PortRanges, "sourceCidrs": d.SourceCidrs,
		"maxRules": d.MaxRules, "maxSessions": d.MaxSessions, "maxPending": d.MaxPending,
		"maxQueued": d.MaxQueued, "bandwidthKbps": d.BandwidthKbps,
		"authStatus": authStatus, "controlState": cs, "businessState": business,
		"firmware": firmware, "lastHeartbeat": fmtTime(lastReported),
		"ruleCount": ruleCount,
		"lastClosedReason": func() string {
			if lastClosed != nil {
				return lastClosed.Code
			}
			return ""
		}(),
		"entryCount": entryCount, "listeningCount": listening, "failedCount": failed,
		"observedRuleCount": observedRules, "unregisteredRuleCount": unregistered,
		"activeSessions": activeSessions, "queued": queued,
		"credentialSlots": slots, "createdAt": d.CreatedAt, "updatedAt": d.UpdatedAt,
		"negotiatedLimits": negotiatedLimitsFor(s, d.ID, ctrl),
	}
	if ctrl != nil {
		row["capacity"] = ctrl.Capacity
		row["limits"] = ctrl.Limits
		row["control"] = map[string]any{"firmware": ctrl.Firmware, "capacity": ctrl.Capacity, "limits": ctrl.Limits, "createdAt": fmtTime(ctrl.CreatedAt), "lastHeartbeat": fmtTime(ctrl.LastPing), "paused": ctrl.Paused}
	} else {
		row["control"] = nil
	}
	return row
}

type liveSessionLite struct {
	Ref        string
	ID         string
	Kind       string
	State      string
	DeviceID   string
	RuleID     string
	RemotePort int
	PeerIP     string
	PeerPort   int
	AcceptedAt string
	BytesUp    int64
	BytesDown  int64
}

func (s *Server) liveLite() []liveSessionLite {
	if s.app == nil {
		return nil
	}
	live := s.app.LiveSessions()
	out := make([]liveSessionLite, 0, len(live))
	for _, si := range live {
		out = append(out, liveSessionLite{
			Ref: si.Ref, ID: si.ID, Kind: si.Kind, State: si.State, DeviceID: si.DeviceID,
			RuleID: si.RuleID, RemotePort: si.RemotePort, PeerIP: si.PeerIP, PeerPort: si.PeerPort,
			AcceptedAt: fmtTime(si.AcceptedAt), BytesUp: si.BytesUp, BytesDown: si.BytesDown,
		})
	}
	return out
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	now := s.now()
	controls := s.buildControlViews()
	rules := s.buildRuleViews()
	live := s.liveLite()
	q := r.URL.Query()
	query := strings.ToLower(strings.TrimSpace(q.Get("q")))
	groupF := q.Get("group")
	statusF := q.Get("status")
	authF := q.Get("authStatus")
	rows := []map[string]any{}
	for i := range p.Devices {
		d := &p.Devices[i]
		if !inGroupScope(ac.Account, d.GroupID) {
			continue
		}
		if groupF != "" && d.GroupID != groupF {
			continue
		}
		if query != "" {
			b, _ := s.deviceBinding(d)
			hay := strings.ToLower(d.ID + " " + d.DisplayName + " " + b.DeviceID + " " + d.Mode + " " + strings.Join(d.Tags, " ") + " " + d.Purpose)
			if !strings.Contains(hay, query) {
				continue
			}
		}
		var history []device.HistoryEvent
		if s.app != nil {
			history = s.app.DeviceHistory(d.ID)
		}
		row := s.deviceView(ac.Account, p, d, controls[d.ID], history, rules, live, now)
		if statusF != "" {
			cs := fmt.Sprint(row["controlState"])
			if cs != statusF && !(statusF == "disabled" && cs == "expired") {
				continue
			}
		}
		if authF != "" && row["authStatus"] != authF {
			continue
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool { return fmt.Sprint(rows[i]["id"]) < fmt.Sprint(rows[j]["id"]) })
	page, next, total, _ := paginateSlice(rows, r)
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"items": page, "nextCursor": next, "total": total,
		"policyVersion": p.Version, "etag": s.store.ETag(),
	})
}

func (s *Server) handleDeviceDetail(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	id := r.PathValue("id")
	p := s.store.Current()
	d, ok := deviceVisible(ac.Account, p, id)
	if !ok || !canRead(ac.Account) {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "device not found", "", "")
		return
	}
	now := s.now()
	controls := s.buildControlViews()
	rules := s.buildRuleViews()
	live := s.liveLite()
	domainRows := map[string]policy.DomainRule{}
	if s.store != nil && !s.store.Ephemeral() {
		if rows, err := s.store.DomainsForInternal(d.InternalID); err == nil {
			for _, dr := range rows {
				if dr.IsCurrent {
					domainRows[dr.RuleID] = dr
				}
			}
		}
	}
	var history []device.HistoryEvent
	if s.app != nil {
		history = s.app.DeviceHistory(d.ID)
	}
	view := s.deviceView(ac.Account, p, d, controls[d.ID], history, rules, live, now)
	// Entries for this device.
	entriesOut := []map[string]any{}
	for i := range p.Entries {
		if p.Entries[i].DeviceID != d.ID {
			continue
		}
		e := p.Entries[i]
		entriesOut = append(entriesOut, map[string]any{
			"id": e.ID, "name": e.Name, "ruleId": e.RuleID, "remotePort": e.RemotePort,
			"allowedSources": e.AllowedSources, "paused": e.Paused, "expiresAt": e.ExpiresAt,
			"owner": e.Owner, "notes": e.Notes,
		})
	}
	// Observed rules for this device.
	ruleRows := []map[string]any{}
	if s.app != nil {
		for _, rs := range s.app.RulesSnapshot() {
			if rs.DeviceID != d.ID {
				continue
			}
			httpsAddress := ""
			if rs.Domain && rs.PublicHost != nil && *rs.PublicHost != "" {
				httpsAddress = "https://" + *rs.PublicHost
			}
			row := map[string]any{
				"deviceId": rs.DeviceID, "ruleId": rs.RuleID, "gen": rs.Gen, "rev": rs.Rev,
				"domain": rs.Domain, "serviceType": rs.ServiceType, "subdomain": rs.Subdomain,
				"tlsName": rs.TLSName, "publicHost": rs.PublicHost, "httpsAddress": httpsAddress,
				"paused":     domainRows[rs.RuleID].Paused,
				"remotePort": rs.RemotePort, "allowedSources": rs.AllowedSources,
				"maxSessions": rs.MaxSessions, "idleTimeoutSec": rs.IdleTimeoutSec,
				"bandwidthKbps": rs.BandwidthKbps, "code": rs.Code, "boundPort": rs.BoundPort,
				"listenerStarted": rs.ListenerStarted, "listenerStartedAt": fmtTime(rs.ListenerStartedAt),
				"updatedAt": fmtTime(rs.UpdatedAt),
			}
			ruleRows = append(ruleRows, row)
		}
	}
	sessionsOut := []map[string]any{}
	for _, si := range live {
		if si.DeviceID != d.ID {
			continue
		}
		sessionsOut = append(sessionsOut, map[string]any{
			"ref": si.Ref, "state": si.State, "deviceId": si.DeviceID, "ruleId": si.RuleID,
			"remotePort": si.RemotePort, "peerIp": maskIPString(si.PeerIP), "peerPort": si.PeerPort,
			"acceptedAt": si.AcceptedAt, "bytesUp": si.BytesUp, "bytesDown": si.BytesDown,
		})
	}
	historyOut := make([]map[string]any, 0, len(history))
	for i := len(history) - 1; i >= 0; i-- {
		h := history[i]
		historyOut = append(historyOut, map[string]any{
			"at": fmtTime(h.At), "kind": h.Kind, "code": h.Code, "firmware": h.Firmware,
			"peerIp": maskIPString(h.PeerIP),
		})
	}
	// Recent changes touching this device.
	changesList := s.changesForTarget(ac.Account, "device:"+d.ID, 10)
	view["entries"] = entriesOut
	view["rules"] = ruleRows
	view["sessions"] = sessionsOut
	view["history"] = historyOut
	view["changes"] = changesList
	view["sampledAt"] = s.now().UTC().Format(time.RFC3339)
	s.writeJSON(w, r, http.StatusOK, view)
}

func (s *Server) changesForTarget(acc Account, target string, limit int) []map[string]any {
	out := []map[string]any{}
	if !canViewAudit(acc) {
		return out
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.changeHistory) - 1; i >= 0 && len(out) < limit; i-- {
		ch := s.changeHistory[i]
		if targetForChange(ch) == target {
			out = append(out, map[string]any{
				"id": ch.ID, "type": ch.Type, "reason": ch.Reason, "actor": ch.Actor,
				"status": ch.Status, "createdAt": ch.CreatedAt, "verified": ch.Verification,
			})
		}
	}
	for _, pc := range s.pending {
		if pc.Target == target && len(out) < limit {
			out = append(out, map[string]any{
				"id": pc.ID, "type": pc.Type, "reason": pc.Reason, "actor": pc.Requester,
				"status": pc.Status, "createdAt": pc.CreatedAt,
			})
		}
	}
	return out
}

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	out := []map[string]any{}
	for i := range p.Groups {
		g := &p.Groups[i]
		if !inGroupScope(ac.Account, g.ID) {
			continue
		}
		devCount, rulesSum, sessSum := 0, 0, 0
		for _, d := range p.Devices {
			if d.GroupID == g.ID {
				devCount++
				rulesSum += d.MaxRules
				sessSum += d.MaxSessions
			}
		}
		poolNames := []string{}
		for _, pid := range g.PortPoolIDs {
			if pl := p.PoolByID(pid); pl != nil {
				poolNames = append(poolNames, pl.Name)
			}
		}
		out = append(out, map[string]any{
			"id": g.ID, "name": g.Name, "description": g.Description, "owner": g.Owner,
			"portPoolIds": g.PortPoolIDs, "portPoolNames": poolNames,
			"allowedSourceCidrs": g.AllowedSourceCidrs,
			"maxDevices":         g.MaxDevices, "maxRulesTotal": g.MaxRulesTotal, "maxSessionsTotal": g.MaxSessionsTotal,
			"deviceCount": devCount, "rulesTotal": rulesSum, "sessionsTotal": sessSum,
			"createdAt": g.CreatedAt, "updatedAt": g.UpdatedAt,
		})
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleGroupDetail(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	id := r.PathValue("id")
	p := s.store.Current()
	g := p.GroupByID(id)
	if g == nil || !inGroupScope(ac.Account, id) {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "group not found", "", "")
		return
	}
	devs := []map[string]any{}
	for i := range p.Devices {
		d := &p.Devices[i]
		if d.GroupID == g.ID {
			devs = append(devs, map[string]any{"id": d.ID, "displayName": d.DisplayName, "enabled": d.Enabled, "maxRules": d.MaxRules, "maxSessions": d.MaxSessions})
		}
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"id": g.ID, "name": g.Name, "description": g.Description, "owner": g.Owner,
		"portPoolIds": g.PortPoolIDs, "allowedSourceCidrs": g.AllowedSourceCidrs,
		"maxDevices": g.MaxDevices, "maxRulesTotal": g.MaxRulesTotal, "maxSessionsTotal": g.MaxSessionsTotal,
		"devices": devs, "createdAt": g.CreatedAt, "updatedAt": g.UpdatedAt,
	})
}

func (s *Server) handleTemplates(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	out := []map[string]any{}
	for i := range p.Templates {
		t := &p.Templates[i]
		if !isSystemAdmin(ac.Account) {
			if t.GroupID == "" || !inGroupScope(ac.Account, t.GroupID) {
				continue
			}
		}
		out = append(out, map[string]any{
			"id": t.ID, "name": t.Name, "description": t.Description, "groupId": t.GroupID,
			"portPoolId": t.PortPoolID, "sourceCidrs": t.SourceCidrs,
			"maxRules": t.MaxRules, "maxSessions": t.MaxSessions, "maxPending": t.MaxPending,
			"maxQueued": t.MaxQueued, "bandwidthKbps": t.BandwidthKbps, "validityDays": t.ValidityDays,
			"version": t.Version, "createdAt": t.CreatedAt, "updatedAt": t.UpdatedAt,
		})
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) ruleObservedFor(deviceID, ruleID string) (map[string]any, bool) {
	if s.app == nil {
		return nil, false
	}
	for _, rs := range s.app.RulesSnapshot() {
		if rs.DeviceID == deviceID && rs.RuleID == ruleID {
			return map[string]any{
				"synced": true, "gen": rs.Gen, "rev": rs.Rev, "remotePort": rs.RemotePort,
				"allowedSources": rs.AllowedSources, "maxSessions": rs.MaxSessions,
				"idleTimeoutSec": rs.IdleTimeoutSec, "bandwidthKbps": rs.BandwidthKbps,
				"code": rs.Code, "boundPort": rs.BoundPort,
				"listenerStarted": rs.ListenerStarted, "listenerStartedAt": fmtTime(rs.ListenerStartedAt),
				"updatedAt": fmtTime(rs.UpdatedAt),
			}, true
		}
	}
	return map[string]any{"synced": false, "code": "", "boundPort": nil, "listenerStarted": false}, false
}

func (s *Server) entryView(acc Account, r *http.Request, p *policy.Policy, e *policy.Entry, rules []ruleViewEntry, hist []historyLite, live []liveSessionLite, now time.Time, controls map[string]*controlView) map[string]any {
	deviceName := ""
	if d := p.DeviceByID(e.DeviceID); d != nil {
		deviceName = d.DisplayName
	}
	observed, hasObs := s.ruleObservedFor(e.DeviceID, e.RuleID)
	// Actual access from history/live.
	var lastPair, lastInbound, lastReject string
	hasSuccess := false
	hasPair := false
	hasInbound := false
	hasReject := false
	for _, h := range hist {
		if h.DeviceID != e.DeviceID || h.RuleID != e.RuleID {
			continue
		}
		if h.ReadyAt != "" {
			hasPair = true
			lastPair = h.ReadyAt
			hasSuccess = true
		}
		if h.ClosedAt != "" {
			hasInbound = true
			lastInbound = h.ClosedAt
		}
		if h.Code != "" && h.Code != "OK" {
			hasReject = true
			lastReject = h.Code
		}
	}
	for _, ls := range live {
		if ls.DeviceID == e.DeviceID && ls.RuleID == e.RuleID {
			hasInbound = true
			lastInbound = ls.AcceptedAt
		}
	}
	actual := map[string]any{
		"verified": hasSuccess, "lastPairedAt": lastPair, "lastInboundAt": lastInbound,
		"lastRejectReason": lastReject,
	}
	if !hasPair {
		actual["lastPairedAt"] = ""
	}
	if !hasInbound {
		actual["lastInboundAt"] = ""
	}
	if !hasReject {
		actual["lastRejectReason"] = ""
	}
	// Counts.
	activeCount, queuedCount := 0, 0
	for _, ls := range live {
		if ls.DeviceID == e.DeviceID && ls.RuleID == e.RuleID {
			if ls.State == "queued" {
				queuedCount++
			} else {
				activeCount++
			}
		}
	}
	status := "planned"
	if e.Paused {
		status = "paused"
	} else if hasObs {
		if observed["code"] == "OK" && observed["listenerStarted"] == true {
			status = "listening"
		} else if c, _ := observed["code"].(string); c != "" && c != "OK" {
			status = "failed"
		} else {
			status = "syncing"
		}
	} else if controls[e.DeviceID] != nil {
		status = "waiting_sync"
	}
	return map[string]any{
		"id": e.ID, "name": e.Name, "owner": e.Owner, "deviceId": e.DeviceID, "deviceName": deviceName,
		"ruleId": e.RuleID, "remotePort": e.RemotePort, "allowedSources": e.AllowedSources,
		"sessionCap": e.SessionCap, "bandwidthCapKbps": e.BandwidthCap, "expectedMaxSessions": e.ExpectedMaxSessions, "expectedIdleTimeoutSec": e.ExpectedIdleTimeoutSec,
		"expectedBandwidthKbps": e.ExpectedBandwidthKbps,
		"expiresAt":             e.ExpiresAt, "paused": e.Paused, "notes": e.Notes,
		"status": status, "observed": observed, "actual": actual,
		"activeSessions": activeCount, "queued": queuedCount,
		"createdAt": e.CreatedAt, "updatedAt": e.UpdatedAt,
		"planned": map[string]any{"deviceId": e.DeviceID, "ruleId": e.RuleID, "remotePort": e.RemotePort},
	}
}

type ruleViewEntry struct {
	DeviceID   string
	RuleID     string
	RemotePort int
	Code       string
	BoundPort  *int
	Started    bool
}

type historyLite struct {
	DeviceID string
	RuleID   string
	ReadyAt  string
	ClosedAt string
	Code     string
}

func (s *Server) historyLites() []historyLite {
	if s.app == nil {
		return nil
	}
	hist := s.app.ConnectionHistory(500)
	out := make([]historyLite, 0, len(hist))
	for i := len(hist) - 1; i >= 0; i-- { // oldest first
		h := hist[i]
		out = append(out, historyLite{
			DeviceID: h.DeviceID, RuleID: h.RuleID, ReadyAt: fmtTime(h.ReadyAt),
			ClosedAt: fmtTime(h.ClosedAt), Code: h.Code,
		})
	}
	return out
}

func (s *Server) handleEntries(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	now := s.now()
	controls := s.buildControlViews()
	live := s.liveLite()
	rules := []ruleViewEntry{}
	hist := s.historyLites()
	q := r.URL.Query()
	statusF := q.Get("status")
	deviceF := q.Get("deviceId")
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	items := []map[string]any{}
	for i := range p.Entries {
		e := &p.Entries[i]
		if !entryVisible(ac.Account, p, e) {
			continue
		}
		if deviceF != "" && e.DeviceID != deviceF {
			continue
		}
		view := s.entryView(ac.Account, r, p, e, rules, hist, live, now, controls)
		if statusF != "" && view["status"] != statusF {
			continue
		}
		if search != "" {
			hay := strings.ToLower(e.Name + " " + e.DeviceID + " " + e.RuleID + " " + strconv.Itoa(e.RemotePort))
			if !strings.Contains(hay, search) {
				continue
			}
		}
		items = append(items, view)
	}
	page, next, total, _ := paginateSlice(items, r)
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": page, "nextCursor": next, "total": total})
}

func (s *Server) handleEntryDetail(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	id := r.PathValue("id")
	p := s.store.Current()
	e := p.EntryByID(id)
	if !entryVisible(ac.Account, p, e) {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "entry not found", "", "")
		return
	}
	now := s.now()
	view := s.entryView(ac.Account, r, p, e, nil, s.historyLites(), s.liveLite(), now, s.buildControlViews())
	view["warnings"] = entryWarnings(p, e)
	s.writeJSON(w, r, http.StatusOK, view)
}

func entryWarnings(p *policy.Policy, e *policy.Entry) []string {
	out := []string{}
	d := p.DeviceByID(e.DeviceID)
	if d == nil {
		return append(out, "设备不存在")
	}
	if !d.Enabled {
		out = append(out, "设备当前已停用，入口无法接入")
	}
	if !d.AuthorizedPort(e.RemotePort) {
		out = append(out, fmt.Sprintf("端口 %d 不在设备授权端口段内", e.RemotePort))
	}
	for _, s := range e.AllowedSources {
		pref, ok := protocol.ParseIPv4Prefix(s)
		if !ok {
			continue
		}
		covered := false
		for _, dc := range d.SourceCidrs {
			dp, ok := protocol.ParseIPv4Prefix(dc)
			if ok && dp.Bits() <= pref.Bits() && dp.Contains(pref.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, fmt.Sprintf("入口来源 %s 超出设备授权", s))
		}
	}
	return out
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	if s.app == nil {
		s.writeJSON(w, r, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	p := s.store.Current()
	now := s.now()
	eng := s.store.Engine()
	q := r.URL.Query()
	deviceF := q.Get("deviceId")
	codeF := q.Get("code")
	items := []map[string]any{}
	live := s.liveLite()
	domainInfo := map[string]policy.DomainRule{}
	if s.store != nil && !s.store.Ephemeral() {
		if rows, err := s.store.AllDomains(); err == nil {
			for _, dr := range rows {
				if dr.IsCurrent {
					domainInfo[dr.InternalID+"\x00"+dr.RuleID] = dr
				}
			}
		}
	}
	for _, rs := range s.app.RulesSnapshot() {
		d := p.DeviceByID(rs.DeviceID)
		if d == nil || !inGroupScope(ac.Account, d.GroupID) {
			continue
		}
		if deviceF != "" && rs.DeviceID != deviceF {
			continue
		}
		if codeF != "" && rs.Code != codeF {
			continue
		}
		active, queued := 0, 0
		for _, ls := range live {
			if ls.DeviceID == rs.DeviceID && ls.RuleID == rs.RuleID {
				if ls.State == "queued" {
					queued++
				} else {
					active++
				}
			}
		}
		if rs.Domain {
			dr := domainInfo[d.InternalID+"\x00"+rs.RuleID]
			paused := dr.Paused
			dec := eng.AuthorizeDomainRule(rs.DeviceID, rs.RuleID, now)
			if paused {
				dec = policy.RuleDecision{Allowed: false, Code: "RULE_PAUSED", Reason: "rule_paused"}
			}
			host := ""
			if rs.PublicHost != nil {
				host = *rs.PublicHost
			}
			addr := ""
			if host != "" {
				addr = "https://" + host
			}
			items = append(items, map[string]any{
				"deviceId": rs.DeviceID, "ruleId": rs.RuleID, "gen": rs.Gen, "rev": rs.Rev,
				"domain": true, "serviceType": rs.ServiceType, "subdomain": rs.Subdomain,
				"tlsName": rs.TLSName, "publicHost": rs.PublicHost, "httpsAddress": addr,
				"paused": paused, "remotePort": 0, "allowedSources": []string{},
				"maxSessions": rs.MaxSessions, "idleTimeoutSec": rs.IdleTimeoutSec,
				"bandwidthKbps": rs.BandwidthKbps, "code": rs.Code, "boundPort": nil,
				"listenerStarted": false, "listenerStartedAt": "",
				"updatedAt": fmtTime(rs.UpdatedAt), "authorization": "domain_rule",
				"entryId": "", "entryName": "",
				"activeSessions": active, "queued": queued,
				"nodeDecision": map[string]any{"allowed": dec.Allowed, "code": dec.Code, "reason": dec.Reason},
			})
			continue
		}
		entry := p.EntryByID("")
		var matchedEntry *policy.Entry
		for i := range p.Entries {
			if p.Entries[i].DeviceID == rs.DeviceID && p.Entries[i].RuleID == rs.RuleID {
				matchedEntry = &p.Entries[i]
				break
			}
		}
		_ = entry
		authState := "legacy_unregistered"
		entryName, entryID := "", ""
		if matchedEntry != nil {
			entryName, entryID = matchedEntry.Name, matchedEntry.ID
			if matchedEntry.RemotePort == rs.RemotePort {
				authState = "registered"
			} else {
				authState = "port_mismatch"
			}
		} else if d.RegisteredOnly {
			authState = "unregistered_denied"
		}
		dec := eng.AuthorizeRule(rs.DeviceID, rs.RuleID, rs.RemotePort, now)
		items = append(items, map[string]any{
			"deviceId": rs.DeviceID, "ruleId": rs.RuleID, "gen": rs.Gen, "rev": rs.Rev,
			"domain": false, "serviceType": "tcp", "publicHost": nil, "httpsAddress": "",
			"paused":     false,
			"remotePort": rs.RemotePort, "allowedSources": rs.AllowedSources,
			"maxSessions": rs.MaxSessions, "idleTimeoutSec": rs.IdleTimeoutSec,
			"bandwidthKbps": rs.BandwidthKbps, "code": rs.Code, "boundPort": rs.BoundPort,
			"listenerStarted": rs.ListenerStarted, "listenerStartedAt": fmtTime(rs.ListenerStartedAt),
			"updatedAt": fmtTime(rs.UpdatedAt), "authorization": authState,
			"entryId": entryID, "entryName": entryName,
			"activeSessions": active, "queued": queued,
			"nodeDecision": map[string]any{"allowed": dec.Allowed, "code": dec.Code, "reason": dec.Reason},
		})
	}
	page, next, total, _ := paginateSlice(items, r)
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": page, "nextCursor": next, "total": total})
}

func (s *Server) handlePortPools(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	out := []map[string]any{}
	for i := range p.PortPools {
		pl := &p.PortPools[i]
		if !isSystemAdmin(ac.Account) {
			if pl.GroupID != "" && !inGroupScope(ac.Account, pl.GroupID) {
				continue
			}
			// Pools assigned to other groups are hidden; pools without owner are shared.
			if pl.GroupID == "" {
				usedByOwn := false
				for _, gid := range ac.Account.Groups {
					if g := p.GroupByID(gid); g != nil {
						for _, pid := range g.PortPoolIDs {
							if pid == pl.ID {
								usedByOwn = true
							}
						}
					}
				}
				if !usedByOwn {
					continue
				}
			}
		}
		entryCount, listenerCount, failedCount := 0, 0, 0
		for _, e := range p.Entries {
			if portInRanges(e.RemotePort, pl.Ranges) {
				entryCount++
			}
		}
		if s.app != nil {
			for _, li := range s.app.Listeners() {
				if portInRanges(li.Route.Port, pl.Ranges) {
					listenerCount++
				}
			}
			for _, rs := range s.app.RulesSnapshot() {
				if portInRanges(rs.RemotePort, pl.Ranges) && rs.Code != "OK" {
					failedCount++
				}
			}
		}
		out = append(out, map[string]any{
			"id": pl.ID, "name": pl.Name, "purpose": pl.Purpose, "groupId": pl.GroupID,
			"ranges": pl.Ranges, "entryCount": entryCount, "listenerCount": listenerCount,
			"failedCount": failedCount,
		})
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": out})
}

func portInRanges(port int, ranges [][2]int) bool {
	for _, r := range ranges {
		if port >= r[0] && port <= r[1] {
			return true
		}
	}
	return false
}

func (s *Server) portRow(p *policy.Policy, port int, rules []map[string]any, listeners map[int]listenerLite, entriesByPort map[int]*policy.Entry, now time.Time) map[string]any {
	status := "free"
	host := s.store.Host()
	var reservedBy []string
	if port == int(s.cfg.ListenAddr.Port()) {
		reservedBy = append(reservedBy, "admin")
	}
	if host != nil && host.ReservesPort(port) {
		if host.ListenAddr.Port() == uint16(port) {
			reservedBy = append(reservedBy, "access")
		} else {
			reservedBy = append(reservedBy, "host")
		}
	}
	for _, rp := range p.Node.ReservedPorts {
		if rp == port {
			reservedBy = append(reservedBy, "node")
		}
	}
	authDevices := []string{}
	for _, d := range p.Devices {
		if !d.IsDomain() && d.AuthorizedPort(port) {
			authDevices = append(authDevices, d.ID)
		}
	}
	poolIDs := []string{}
	for i := range p.PortPools {
		if portInRanges(port, p.PortPools[i].Ranges) {
			poolIDs = append(poolIDs, p.PortPools[i].ID)
		}
	}
	var entry *policy.Entry
	if entriesByPort != nil {
		entry = entriesByPort[port]
	} else {
		for i := range p.Entries {
			if p.Entries[i].RemotePort == port {
				entry = &p.Entries[i]
				break
			}
		}
	}
	listener, hasListener := listeners[port]
	var rule map[string]any
	var failedCode string
	for _, rv := range rules {
		if intAny(rv["remotePort"]) == port {
			rule = rv
			if c, _ := rv["code"].(string); c != "" && c != "OK" {
				failedCode = c
			}
			break
		}
	}
	switch {
	case len(reservedBy) > 0:
		status = "reserved"
	case hasListener && listener.Started:
		status = "listening"
	case hasListener && !listener.Started:
		status = "reclaiming"
	case failedCode != "":
		status = "bind_failed"
	case entry != nil:
		status = "allocated_unlistening"
	case rule != nil:
		status = "allocated_unlistening"
	}
	row := map[string]any{
		"port": port, "status": status, "reservedBy": reservedBy,
		"authorizedDevices": authDevices, "poolIds": poolIDs,
		"entry": nil, "rule": rule, "listener": nil,
		"firewall": "unrecorded",
	}
	if entry != nil {
		row["entry"] = map[string]any{
			"id": entry.ID, "name": entry.Name, "deviceId": entry.DeviceID, "ruleId": entry.RuleID,
			"owner": entry.Owner, "paused": entry.Paused, "changedAt": entry.UpdatedAt,
		}
	}
	if hasListener {
		row["listener"] = map[string]any{
			"started": listener.Started, "startedAt": fmtTime(listener.StartedAt),
			"bindAddr": listener.BindAddr,
		}
	}
	if failedCode != "" {
		row["failureCode"] = failedCode
	}
	return row
}

type listenerLite struct {
	Started   bool
	StartedAt time.Time
	BindAddr  string
}

func intAny(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case float64:
		return int(x)
	case uint32:
		return int(x)
	}
	return 0
}

func (s *Server) handlePorts(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	now := s.now()
	rules := []map[string]any{}
	if s.app != nil {
		for _, rs := range s.app.RulesSnapshot() {
			d := p.DeviceByID(rs.DeviceID)
			if d == nil || !inGroupScope(ac.Account, d.GroupID) || rs.Domain {
				continue
			}
			rules = append(rules, map[string]any{"deviceId": rs.DeviceID, "ruleId": rs.RuleID, "remotePort": rs.RemotePort, "code": rs.Code, "gen": rs.Gen, "boundPort": rs.BoundPort})
		}
	}
	listeners := map[int]listenerLite{}
	if s.app != nil {
		for _, li := range s.app.Listeners() {
			d := p.DeviceByID(li.Route.DeviceID)
			if d == nil || !inGroupScope(ac.Account, d.GroupID) {
				continue
			}
			listeners[li.Route.Port] = listenerLite{Started: li.Started, StartedAt: li.StartedAt, BindAddr: li.BindAddr}
		}
	}
	entriesByPort := map[int]*policy.Entry{}
	for i := range p.Entries {
		if entryVisible(ac.Account, p, &p.Entries[i]) {
			entriesByPort[p.Entries[i].RemotePort] = &p.Entries[i]
		}
	}
	q := r.URL.Query()
	portFilter := q.Get("port")
	rangeFilter := q.Get("range")
	statusF := q.Get("status")
	var ports []int
	seen := map[int]bool{}
	addPort := func(port int) {
		if port >= 1024 && port <= 65535 && !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
	}
	// Entry ports and listeners visible.
	for i := range p.Entries {
		e := &p.Entries[i]
		if !entryVisible(ac.Account, p, e) {
			continue
		}
		if q.Get("deviceId") == "" || e.DeviceID == q.Get("deviceId") {
			addPort(e.RemotePort)
		}
	}
	if q.Get("deviceId") == "" {
		for port := range listeners {
			addPort(port)
		}
		if isSystemAdmin(ac.Account) {
			addPort(int(s.cfg.ListenAddr.Port()))
			if host := s.store.Host(); host != nil {
				for _, rp := range host.ReservedPorts {
					addPort(rp)
				}
			}
			for _, rp := range p.Node.ReservedPorts {
				addPort(rp)
			}
		} else {
			addPort(int(s.cfg.ListenAddr.Port()))
		}
	}
	if portFilter != "" {
		if n, err := strconv.Atoi(portFilter); err == nil {
			addPort(n)
		}
	}
	if rangeFilter != "" {
		parts := strings.Split(rangeFilter, "-")
		lo, err1 := strconv.Atoi(parts[0])
		hi, err2 := lo, error(nil)
		if len(parts) == 2 {
			hi, err2 = strconv.Atoi(parts[1])
		}
		if err1 != nil || err2 != nil || lo < 1024 || hi > 65535 || hi < lo {
			s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "range must be lo-hi within 1024..65535", "range", "")
			return
		}
		if hi-lo > 1999 {
			hi = lo + 1999
		}
		for port := lo; port <= hi; port++ {
			addPort(port)
		}
	}
	if portFilter == "" && rangeFilter == "" && q.Get("pool") != "" {
		for i := range p.PortPools {
			if p.PortPools[i].ID == q.Get("pool") {
				for _, rr := range p.PortPools[i].Ranges {
					lo, hi := rr[0], rr[1]
					if hi-lo > 500 {
						hi = lo + 500
					}
					for port := lo; port <= hi; port++ {
						addPort(port)
					}
				}
			}
		}
	}
	sort.Ints(ports)
	items := []map[string]any{}
	for _, port := range ports {
		row := s.portRow(p, port, rules, listeners, entriesByPort, now)
		if statusF != "" && row["status"] != statusF {
			continue
		}
		if d := q.Get("deviceId"); d != "" {
			// Only show ports authorized or assigned to this device.
			found := row["entry"] != nil
			if e, ok := row["entry"].(map[string]any); ok && e["deviceId"] != d {
				found = false
			}
			for _, id := range row["authorizedDevices"].([]string) {
				if id == d {
					found = true
				}
			}
			if !found {
				continue
			}
		}
		items = append(items, row)
	}
	// Range summary.
	poolSummary := []map[string]any{}
	for i := range p.PortPools {
		pl := &p.PortPools[i]
		poolSummary = append(poolSummary, map[string]any{"id": pl.ID, "name": pl.Name, "groupId": pl.GroupID, "ranges": pl.Ranges, "purpose": pl.Purpose})
	}
	page, next, total, _ := paginateSlice(items, r)
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"items": page, "nextCursor": next, "total": total,
		"pools":      poolSummary,
		"limitsNote": "空闲仅表示本系统未占用；实际绑定仍可能因主机进程占用而失败",
	})
}

func (s *Server) handleAccessPolicies(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	devicesOut := []map[string]any{}
	for i := range p.Devices {
		d := &p.Devices[i]
		if !inGroupScope(ac.Account, d.GroupID) {
			continue
		}
		if d.IsDomain() {
			continue
		}
		entriesOut := []map[string]any{}
		for j := range p.Entries {
			e := &p.Entries[j]
			if e.DeviceID == d.ID {
				entriesOut = append(entriesOut, map[string]any{
					"id": e.ID, "name": e.Name, "ruleId": e.RuleID, "remotePort": e.RemotePort,
					"allowedSources": e.AllowedSources, "paused": e.Paused, "expiresAt": e.ExpiresAt,
				})
			}
		}
		devicesOut = append(devicesOut, map[string]any{
			"deviceId": d.ID, "displayName": d.DisplayName, "groupId": d.GroupID,
			"sourceCidrs": d.SourceCidrs, "registeredOnly": d.RegisteredOnly, "entries": entriesOut,
		})
	}
	setsOut := []map[string]any{}
	for _, a := range p.AccessSets {
		setsOut = append(setsOut, map[string]any{"id": a.ID, "name": a.Name, "description": a.Description, "cidrs": a.CIDRs, "updatedAt": a.UpdatedAt})
	}
	order := []string{
		"设备和控制代有效", "入口身份及端口匹配", "未过期且允许新接入",
		"未命中节点、设备或入口封禁", "同时满足设备、规则及入口来源限制", "配额检查", "立即配对或短队列",
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"devices": devicesOut, "accessSets": setsOut, "evaluationOrder": order,
		"blocksTakePrecedence": true,
	})
}

func (s *Server) handleAccessSimulate(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	if err := hasOnlyKeys(m, "deviceId", "entryId", "ruleId", "remotePort", "sourceIp"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	var deviceID, entryID, ruleID, sourceIP string
	_ = decodeField(m, "deviceId", &deviceID, false)
	_ = decodeField(m, "entryId", &entryID, false)
	_ = decodeField(m, "ruleId", &ruleID, false)
	port := 0
	if rawPort, ok := m["remotePort"]; ok {
		var n int
		if err := decodeStrictJSON(rawPort, &n); err != nil {
			s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "remotePort must be an integer", "remotePort", "")
			return
		}
		port = n
	}
	if rawIP, ok := m["sourceIp"]; ok {
		if err := decodeStrictJSON(rawIP, &sourceIP); err != nil {
			s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "sourceIp must be a string", "sourceIp", "")
			return
		}
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(sourceIP))
	if err != nil || !ip.Is4() || ip.Is4In6() {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "sourceIp must be a canonical IPv4 address", "sourceIp", "")
		return
	}
	p := s.store.Current()
	now := s.now()
	var entry *policy.Entry
	if entryID != "" {
		entry = p.EntryByID(entryID)
		if !entryVisible(ac.Account, p, entry) {
			s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "entry not found", "", "")
			return
		}
		deviceID, ruleID, port = entry.DeviceID, entry.RuleID, entry.RemotePort
	} else {
		d, ok := deviceVisible(ac.Account, p, deviceID)
		if !ok {
			s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "device not found", "", "")
			return
		}
		_ = d
		for i := range p.Entries {
			if p.Entries[i].DeviceID == deviceID && p.Entries[i].RuleID == ruleID {
				entry = &p.Entries[i]
				break
			}
		}
	}
	if deviceID == "" {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "deviceId or entryId is required", "deviceId", "")
		return
	}
	dev := p.DeviceByID(deviceID)
	if dev == nil {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "device not found", "", "")
		return
	}
	if dev.IsDomain() {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "domain-mode devices have no source/CIDR admission policy", "deviceId", "")
		return
	}
	if entry == nil && port == 0 {
		port = 1
	}
	layer := func(name, status, detail string) map[string]any {
		return map[string]any{"layer": name, "status": status, "detail": detail}
	}
	layers := []map[string]any{}
	allowed := true
	denyCode := ""
	denyLayer := ""
	deny := func(name, code, detail string) {
		layers = append(layers, layer(name, "fail", detail))
		if allowed {
			allowed = false
			denyCode = code
			denyLayer = name
		}
	}
	pass := func(name, detail string) { layers = append(layers, layer(name, "pass", detail)) }
	// 1 Device/control/entry.
	control := s.buildControlViews()[deviceID]
	expired := expiryExpired(dev.ExpiresAt, now)
	switch {
	case !dev.Enabled:
		deny("device", "DEVICE_DISABLED", "设备已停用")
	case expired:
		deny("device", "DEVICE_EXPIRED", "设备授权已过期")
	case control == nil:
		deny("device", "DEVICE_OFFLINE", "设备当前没有控制连接（仅基于策略模拟）")
	default:
		pass("device", "设备授权有效，控制连接在线")
	}
	if entry == nil {
		if dev.RegisteredOnly {
			deny("entry", "PORT_DENIED", "设备仅允许已登记入口，该规则未登记")
		} else {
			pass("entry", "旧设备兼容模式：未登记规则允许（需设备上报端口确认）")
		}
	} else {
		switch {
		case entry.RemotePort != port:
			deny("entry", "PORT_DENIED", fmt.Sprintf("入口绑定端口 %d 与规则端口 %d 不一致", entry.RemotePort, port))
		case entry.Paused:
			deny("entry", "ENTRY_PAUSED", "入口处于暂停接入状态")
		case expiryExpired(entry.ExpiresAt, now):
			deny("entry", "ENTRY_EXPIRED", "入口已过期")
		default:
			pass("entry", "入口身份、端口与有效期匹配")
		}
	}
	// 2 Blocks.
	blocked := false
	var blockReason string
	for _, b := range p.Blocks {
		if !b.Permanent {
			t, err := policy.ParseTime(b.ExpiresAt)
			if err != nil || !t.After(now) {
				continue
			}
		}
		match := false
		switch b.Scope {
		case "node":
			match = true
		case "device":
			match = b.Target == deviceID
		case "entry":
			match = entry != nil && b.Target == entry.ID
		}
		if !match {
			continue
		}
		if pref, ok := protocol.ParseIPv4Prefix(b.CIDR); ok && pref.Contains(ip) {
			blocked = true
			blockReason = fmt.Sprintf("%s %s %s", b.Scope, b.Target, b.CIDR)
			break
		}
	}
	if blocked {
		deny("block", "BLOCKED", "命中来源封禁："+blockReason)
	} else {
		pass("block", "未命中节点、设备或入口封禁")
	}
	// 3 Maintenance.
	maintHit := ""
	eng := s.store.Engine()
	entryIDForMaint := ""
	if entry != nil {
		entryIDForMaint = entry.ID
	}
	if ms := eng.MaintenanceFor(deviceID, entryIDForMaint, now); len(ms) > 0 {
		maintHit = ms[0].Scope + " " + ms[0].Target
	}
	if maintHit != "" {
		deny("maintenance", "MAINTENANCE", "命中维护窗口："+maintHit)
	} else {
		pass("maintenance", "无生效维护窗口")
	}
	// 4 Source restrictions.
	ruleSources := []string(nil)
	if s.app != nil {
		for _, rs := range s.app.RulesSnapshot() {
			if rs.DeviceID == deviceID && rs.RuleID == ruleID {
				ruleSources = rs.AllowedSources
				break
			}
		}
	}
	runIn := func(sources []string) bool {
		for _, s := range sources {
			if pref, ok := protocol.ParseIPv4Prefix(s); ok && pref.Contains(ip) {
				return true
			}
		}
		return false
	}
	switch {
	case len(ruleSources) == 0:
		layers = append(layers, layer("rule_acl", "unverified", "未找到该设备规则上报，无法核对规则来源集合"))
	case !runIn(ruleSources):
		deny("rule_acl", "ACL_DENIED", "来源不在规则 allowedSources 内")
	default:
		pass("rule_acl", "来源在规则 allowedSources 内")
	}
	if !runIn(dev.SourceCidrs) {
		deny("device_sources", "ACL_DENIED", "来源不在设备授权 sourceCidrs 内")
	} else {
		pass("device_sources", "来源在设备授权 sourceCidrs 内")
	}
	if entry != nil && len(entry.AllowedSources) > 0 {
		if !runIn(entry.AllowedSources) {
			deny("entry_sources", "ACL_DENIED", "来源不在入口白名单内")
		} else {
			pass("entry_sources", "来源在入口白名单内")
		}
	} else {
		pass("entry_sources", "入口未额外收窄来源")
	}
	// 5 Capacity.
	_, pendingN, activeN := s.appTotals()
	capacity := map[string]any{
		"active": activeN, "pending": pendingN,
		"nodeMaxSessions": p.Node.MaxSessions, "nodeMaxPending": p.Node.MaxPending,
		"nodeMaxQueued": p.Node.MaxQueued, "queueTimeoutMs": p.Node.QueueTimeoutMs,
	}
	layers = append(layers, layer("capacity", "info", fmt.Sprintf("当前节点活动 %d / 待配对 %d；仅模拟不建立连接", activeN, pendingN)))
	resp := map[string]any{
		"allowed": allowed, "code": denyCode, "deniedLayer": denyLayer,
		"layers": layers, "capacity": capacity, "sourceIp": sourceIP,
		"deviceId": deviceID, "ruleId": ruleID, "remotePort": port,
	}
	s.writeJSON(w, r, http.StatusOK, resp)
}

func (s *Server) appTotals() (queued, pending, active int) {
	if s.app == nil {
		return 0, 0, 0
	}
	return s.app.SessionTotals()
}

func (s *Server) handleBlocks(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	now := s.now()
	items := []map[string]any{}
	for i := range p.Blocks {
		b := &p.Blocks[i]
		visible := true
		switch b.Scope {
		case "node":
			visible = isSystemAdmin(ac.Account)
		case "device":
			_, visible = deviceVisible(ac.Account, p, b.Target)
		case "entry":
			visible = entryVisible(ac.Account, p, p.EntryByID(b.Target))
		}
		if !visible {
			continue
		}
		active := b.Permanent
		expired := false
		if !b.Permanent {
			if t, err := policy.ParseTime(b.ExpiresAt); err == nil {
				active = t.After(now)
				expired = !active
			}
		}
		items = append(items, map[string]any{
			"id": b.ID, "scope": b.Scope, "target": b.Target, "cidr": b.CIDR,
			"permanent": b.Permanent, "expiresAt": b.ExpiresAt, "reason": b.Reason,
			"createdBy": b.CreatedBy, "createdAt": b.CreatedAt, "closeExisting": b.CloseExisting,
			"active": active, "expired": expired,
		})
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": items})
}

// avoid unused imports when build tags vary
var _ = telemetry.Rule{}
var _ = audit.Entry{}
