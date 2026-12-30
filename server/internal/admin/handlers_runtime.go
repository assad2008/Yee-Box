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
	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/session"
	"yeebox/server/internal/telemetry"
)

func (s *Server) ensureFreshSample() {
	now := s.now()
	last := s.telemetry.LastSampleAt()
	if last.IsZero() || now.Sub(last) >= 4*time.Second {
		s.CollectNow()
	}
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	if s.app == nil {
		s.writeJSON(w, r, http.StatusOK, map[string]any{"items": []any{}, "nextCursor": "", "total": 0})
		return
	}
	p := s.store.Current()
	now := s.now()
	q := r.URL.Query()
	deviceF, ruleF, stateF := q.Get("deviceId"), q.Get("ruleId"), q.Get("state")
	items := []map[string]any{}
	for _, si := range s.app.LiveSessions() {
		d := p.DeviceByID(si.DeviceID)
		if d == nil || !inGroupScope(ac.Account, d.GroupID) {
			continue
		}
		if deviceF != "" && si.DeviceID != deviceF {
			continue
		}
		if ruleF != "" && si.RuleID != ruleF {
			continue
		}
		if stateF != "" {
			if stateF == "queued" && si.State != "queued" {
				continue
			}
			if stateF == "active" && si.State != "active" {
				continue
			}
			if stateF == "pending" && si.State != "pending" && si.State != "binding" {
				continue
			}
		}
		pa := float64(0)
		if si.State == "active" && !si.ReadyAt.IsZero() {
			pa = now.Sub(si.ReadyAt).Seconds()
		}
		items = append(items, map[string]any{
			"ref": si.Ref, "kind": si.Kind, "state": si.State, "deviceId": si.DeviceID,
			"ruleId": si.RuleID, "remotePort": si.RemotePort,
			"peerIp": maskIPString(si.PeerIP), "peerPort": si.PeerPort,
			"acceptedAt": fmtTime(si.AcceptedAt), "bindAt": fmtTime(si.BindAt), "readyAt": fmtTime(si.ReadyAt),
			"queueDeadline": fmtTime(si.QueueDeadline), "bindDeadline": fmtTime(si.BindDeadline),
			"bytesUp": si.BytesUp, "bytesDown": si.BytesDown, "announced": si.Announced,
			"queuePosition": si.QueuePosition, "ageSec": now.Sub(si.AcceptedAt).Seconds(),
			"activeSec": pa,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["acceptedAt"]) > fmt.Sprint(items[j]["acceptedAt"])
	})
	page, next, total, _ := paginateSlice(items, r)
	qn, pn, an := s.app.SessionTotals()
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"items": page, "nextCursor": next, "total": total,
		"counts": map[string]any{"queued": qn, "pending": pn, "active": an},
	})
}

func timelineForLive(si session.SessionInfo) []map[string]any {
	ev := []map[string]any{
		{"step": "public_accept", "label": "公网接入", "observed": true, "at": fmtTime(si.AcceptedAt)},
	}
	if si.Kind == "queued" || si.State == "queued" {
		ev = append(ev, map[string]any{"step": "queued", "label": "进入短队列", "observed": true, "at": fmtTime(si.AcceptedAt), "detail": fmt.Sprintf("队列位置 %d，截止 %s", si.QueuePosition, fmtTime(si.QueueDeadline))})
	} else {
		ev = append(ev, map[string]any{"step": "queued", "label": "进入短队列", "observed": false, "at": "", "detail": "无记录"})
	}
	ev = append(ev,
		map[string]any{"step": "open_sent", "label": "发出 OPEN", "observed": si.Announced, "at": "", "detail": map[bool]string{true: "已发送", false: "无记录"}[si.Announced]},
		map[string]any{"step": "bind_received", "label": "收到 BIND", "observed": !si.BindAt.IsZero(), "at": fmtTime(si.BindAt), "detail": map[bool]string{true: "已收到", false: "无记录"}[!si.BindAt.IsZero()]},
		map[string]any{"step": "ready_sent", "label": "发出 READY", "observed": !si.ReadyAt.IsZero(), "at": fmtTime(si.ReadyAt), "detail": map[bool]string{true: "已发出", false: "无记录"}[!si.ReadyAt.IsZero()]},
		map[string]any{"step": "closed", "label": "关闭", "observed": false, "at": "", "detail": "无记录（仍活动）"},
	)
	return ev
}

func timelineForHistory(h session.HistoryEntry) []map[string]any {
	return []map[string]any{
		{"step": "public_accept", "label": "公网接入", "observed": !h.AcceptedAt.IsZero(), "at": fmtTime(h.AcceptedAt)},
		{"step": "queued", "label": "进入短队列", "observed": h.QueueMs > 0, "at": "", "detail": fmt.Sprintf("排队 %d ms", h.QueueMs)},
		{"step": "open_sent", "label": "发出 OPEN", "observed": !h.BindAt.IsZero() || h.ReadyAt.IsZero() == false, "at": "", "detail": ""},
		{"step": "bind_received", "label": "收到 BIND", "observed": !h.BindAt.IsZero(), "at": fmtTime(h.BindAt), "detail": map[bool]string{true: "已收到", false: "无记录"}[!h.BindAt.IsZero()]},
		{"step": "ready_sent", "label": "发出 READY", "observed": !h.ReadyAt.IsZero(), "at": fmtTime(h.ReadyAt), "detail": map[bool]string{true: "已发出", false: "无记录"}[!h.ReadyAt.IsZero()]},
		{"step": "closed", "label": "关闭", "observed": true, "at": fmtTime(h.ClosedAt), "detail": h.Code},
	}
}

func (s *Server) handleSessionDetail(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	ref := r.PathValue("ref")
	p := s.store.Current()
	if s.app != nil {
		if si, ok := s.app.LiveSession(ref); ok {
			d := p.DeviceByID(si.DeviceID)
			if d == nil || !inGroupScope(ac.Account, d.GroupID) {
				s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "connection not found", "", "")
				return
			}
			peer := peerForView(ac, r, si.PeerIP, "session:"+si.Ref, s)
			s.writeJSON(w, r, http.StatusOK, map[string]any{
				"live": true, "ref": si.Ref, "id": si.ID, "kind": si.Kind, "state": si.State,
				"deviceId": si.DeviceID, "ruleId": si.RuleID, "remotePort": si.RemotePort,
				"peerIp": peer, "peerPort": si.PeerPort,
				"acceptedAt": fmtTime(si.AcceptedAt), "bindAt": fmtTime(si.BindAt), "readyAt": fmtTime(si.ReadyAt),
				"queueDeadline": fmtTime(si.QueueDeadline), "bindDeadline": fmtTime(si.BindDeadline),
				"bytesUp": si.BytesUp, "bytesDown": si.BytesDown, "announced": si.Announced,
				"queuePosition": si.QueuePosition, "timeline": timelineForLive(si),
			})
			return
		}
	}
	if s.app != nil {
		for _, h := range s.history(ac.Account, p, time.Time{}, time.Time{}, ref) {
			if h.Ref != ref && h.ID != ref {
				continue
			}
			d := p.DeviceByID(h.DeviceID)
			if d == nil || !inGroupScope(ac.Account, d.GroupID) {
				s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "connection not found", "", "")
				return
			}
			peer := peerForView(ac, r, h.PeerIP, "connection:"+h.Ref, s)
			s.writeJSON(w, r, http.StatusOK, map[string]any{
				"live": false, "ref": h.Ref, "id": h.ID, "kind": "session", "state": h.StateAtClose,
				"deviceId": h.DeviceID, "ruleId": h.RuleID, "remotePort": h.RemotePort,
				"peerIp": peer, "peerPort": h.PeerPort,
				"acceptedAt": fmtTime(h.AcceptedAt), "bindAt": fmtTime(h.BindAt), "readyAt": fmtTime(h.ReadyAt),
				"closedAt": fmtTime(h.ClosedAt), "code": h.Code,
				"bytesUp": h.BytesUp, "bytesDown": h.BytesDown,
				"queueMs": h.QueueMs, "pairMs": h.PairMs, "durationMs": h.DurationMs,
				"timeline": timelineForHistory(h),
			})
			return
		}
	}
	s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "connection not found", "", "")
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	q := r.URL.Query()
	deviceF, ruleF, codeF := q.Get("deviceId"), q.Get("ruleId"), q.Get("code")
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	from, _ := policy.ParseTime(q.Get("from"))
	to, _ := policy.ParseTime(q.Get("to"))
	items := []map[string]any{}
	if s.app != nil {
		for _, h := range s.history(ac.Account, p, from, to, "") {
			d := p.DeviceByID(h.DeviceID)
			if d == nil || !inGroupScope(ac.Account, d.GroupID) {
				continue
			}
			if deviceF != "" && h.DeviceID != deviceF {
				continue
			}
			if ruleF != "" && h.RuleID != ruleF {
				continue
			}
			if codeF != "" && h.Code != codeF {
				continue
			}
			if !from.IsZero() && h.ClosedAt.Before(from) {
				continue
			}
			if !to.IsZero() && h.ClosedAt.After(to) {
				continue
			}
			if search != "" {
				hay := strings.ToLower(h.DeviceID + " " + h.RuleID + " " + h.Code + " " + h.Ref + " " + maskIPString(h.PeerIP))
				if !strings.Contains(hay, search) {
					continue
				}
			}
			items = append(items, map[string]any{
				"ref": h.Ref, "deviceId": h.DeviceID, "ruleId": h.RuleID, "remotePort": h.RemotePort,
				"peerIp": maskIPString(h.PeerIP), "peerPort": h.PeerPort,
				"acceptedAt": fmtTime(h.AcceptedAt), "readyAt": fmtTime(h.ReadyAt), "closedAt": fmtTime(h.ClosedAt),
				"stateAtClose": h.StateAtClose, "code": h.Code,
				"bytesUp": h.BytesUp, "bytesDown": h.BytesDown, "queueMs": h.QueueMs,
				"pairMs": h.PairMs, "durationMs": h.DurationMs,
			})
		}
	}
	page, next, total, _ := paginateSlice(items, r)
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": page, "nextCursor": next, "total": total})
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	s.ensureFreshSample()
	p := s.store.Current()
	now := s.now().UTC()
	q := r.URL.Query()
	rangeName := q.Get("range")
	if rangeName == "" {
		rangeName = "1h"
	}
	var from, to time.Time
	if rangeName == "custom" {
		var err1, err2 error
		from, err1 = policy.ParseTime(q.Get("from"))
		to, err2 = policy.ParseTime(q.Get("to"))
		if err1 != nil || err2 != nil || from.IsZero() || to.IsZero() || !to.After(from) {
			s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "custom range requires valid from and to (RFC3339)", "", "")
			return
		}
		if to.Sub(from) > 400*24*time.Hour {
			s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "range too large", "", "")
			return
		}
	}
	res := s.telemetry.Traffic(rangeName, from, to, now)
	qDevice, qGroup, qEntry := q.Get("deviceId"), q.Get("groupId"), q.Get("entryId")
	usage, err := s.usageRows(ac.Account, p, res.Summary.From, res.Summary.To, qDevice, qGroup, qEntry)
	if err != nil {
		s.writeError(w, r, 503, "STORAGE_FAILED", "traffic unavailable", "", "")
		return
	}
	type agg struct{ bytesUp, bytesDown int64 }
	byDev := map[string]*agg{}
	byEntry := map[string]*agg{}
	byGroup := map[string]*agg{}
	activeByDev := map[string]int{}
	if s.app != nil {
		for _, si := range s.app.LiveSessions() {
			if si.State == "active" {
				activeByDev[si.DeviceID]++
			}
		}
	}
	add := func(m map[string]*agg, id string, v bytePair) {
		if m[id] == nil {
			m[id] = &agg{}
		}
		m[id].bytesUp += v.up
		m[id].bytesDown += v.down
	}
	var su, sd int64
	for k, v := range usage {
		add(byDev, k.identity, v)
		add(byGroup, k.group, v)
		add(byEntry, k.entry, v)
		su += v.up
		sd += v.down
	}
	type rankRow struct {
		ID        string `json:"id"`
		Name      string `json:"name,omitempty"`
		GroupID   string `json:"groupId,omitempty"`
		BytesUp   int64  `json:"bytesUp"`
		BytesDown int64  `json:"bytesDown"`
		Active    int    `json:"activeSessions,omitempty"`
	}
	byDevice := []rankRow{}
	for _, d := range p.Devices {
		if !inGroupScope(ac.Account, d.GroupID) {
			continue
		}
		a := byDev[d.ID]
		if a == nil {
			continue
		}
		byDevice = append(byDevice, rankRow{ID: d.ID, Name: d.DisplayName, GroupID: d.GroupID, BytesUp: a.bytesUp, BytesDown: a.bytesDown, Active: activeByDev[d.ID]})
	}
	sort.Slice(byDevice, func(i, j int) bool {
		return byDevice[i].BytesUp+byDevice[i].BytesDown > byDevice[j].BytesUp+byDevice[j].BytesDown
	})
	byGroupRows := []rankRow{}
	for _, g := range p.Groups {
		if !inGroupScope(ac.Account, g.ID) {
			continue
		}
		if qGroup != "" && g.ID != qGroup {
			continue
		}
		a := byGroup[g.ID]
		if a == nil {
			continue
		}
		byGroupRows = append(byGroupRows, rankRow{ID: g.ID, Name: g.Name, BytesUp: a.bytesUp, BytesDown: a.bytesDown})
	}
	sort.Slice(byGroupRows, func(i, j int) bool {
		return byGroupRows[i].BytesUp+byGroupRows[i].BytesDown > byGroupRows[j].BytesUp+byGroupRows[j].BytesDown
	})
	byEntryRows := []rankRow{}
	for _, e := range p.Entries {
		if !entryVisible(ac.Account, p, &e) {
			continue
		}
		if qEntry != "" && e.ID != qEntry {
			continue
		}
		if qDevice != "" && e.DeviceID != qDevice {
			continue
		}
		a := byEntry[e.ID]
		if a == nil {
			continue
		}
		byEntryRows = append(byEntryRows, rankRow{ID: e.ID, Name: e.Name, GroupID: e.DeviceID, BytesUp: a.bytesUp, BytesDown: a.bytesDown})
	}
	sort.Slice(byEntryRows, func(i, j int) bool {
		return byEntryRows[i].BytesUp+byEntryRows[i].BytesDown > byEntryRows[j].BytesUp+byEntryRows[j].BytesDown
	})
	out := map[string]any{
		"range": rangeName, "from": res.Summary.From, "to": res.Summary.To,
		"rankings":      map[string]any{"byDevice": byDevice, "byGroup": byGroupRows, "byEntry": byEntryRows},
		"directionNote": "bytesDown 为客户端到设备，bytesUp 为设备到客户端",
	}
	if isSystemAdmin(ac.Account) && qDevice == "" && qGroup == "" && qEntry == "" {
		out["summary"] = res.Summary
		out["series"] = res.Series
		out["restricted"] = false
	} else {
		out["summary"] = map[string]any{"bytesUp": su, "bytesDown": sd, "hasSamples": len(usage) > 0, "scope": "filtered_interval"}
		out["series"] = []any{}
		out["restricted"] = true
	}
	s.writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	q := r.URL.Query()
	deviceF, ruleF, codeF, kindF := q.Get("deviceId"), q.Get("ruleId"), q.Get("code"), q.Get("kind")
	from, _ := policy.ParseTime(q.Get("from"))
	to, _ := policy.ParseTime(q.Get("to"))
	type ev struct {
		at   time.Time
		item map[string]any
	}
	var events []ev
	visibleDev := map[string]bool{}
	for _, d := range p.Devices {
		if inGroupScope(ac.Account, d.GroupID) {
			visibleDev[d.ID] = true
			if s.app != nil {
				for _, h := range s.app.DeviceHistory(d.ID) {
					evItem := map[string]any{
						"at": fmtTime(h.At), "kind": h.Kind, "deviceId": d.ID, "code": h.Code,
						"firmware": h.Firmware, "peerIp": maskIPString(h.PeerIP),
						"message": eventMessage(h.Kind, h.Code), "source": "device",
					}
					events = append(events, ev{at: h.At, item: evItem})
				}
			}
		}
	}
	if s.app != nil {
		for _, h := range s.history(ac.Account, p, from, to, "") {
			if !visibleDev[h.DeviceID] {
				continue
			}
			at := h.ClosedAt
			evItem := map[string]any{
				"at": fmtTime(at), "kind": "connection_closed", "deviceId": h.DeviceID,
				"ruleId": h.RuleID, "port": h.RemotePort, "code": h.Code,
				"ref": h.Ref, "peerIp": maskIPString(h.PeerIP),
				"durationMs": h.DurationMs, "bytesUp": h.BytesUp, "bytesDown": h.BytesDown,
				"message": fmt.Sprintf("连接关闭 %s（%d ms）", h.Code, h.DurationMs), "source": "session",
			}
			events = append(events, ev{at: at, item: evItem})
		}
		for _, rs := range s.app.RulesSnapshot() {
			if !visibleDev[rs.DeviceID] {
				continue
			}
			if rs.Code == "" || rs.Code == "OK" {
				continue
			}
			events = append(events, ev{at: rs.UpdatedAt, item: map[string]any{
				"at": fmtTime(rs.UpdatedAt), "kind": "rule_failed", "deviceId": rs.DeviceID,
				"ruleId": rs.RuleID, "port": rs.RemotePort, "code": rs.Code, "gen": rs.Gen,
				"message": fmt.Sprintf("规则 %s 失败：%s", rs.RuleID, rs.Code), "source": "listener",
			}})
		}
	}
	filtered := make([]map[string]any, 0, len(events))
	for _, e := range events {
		it := e.item
		if deviceF != "" && it["deviceId"] != deviceF {
			continue
		}
		if ruleF != "" && it["ruleId"] != ruleF {
			continue
		}
		if codeF != "" && it["code"] != codeF {
			continue
		}
		if kindF != "" && it["kind"] != kindF {
			continue
		}
		if !from.IsZero() && e.at.Before(from) {
			continue
		}
		if !to.IsZero() && e.at.After(to) {
			continue
		}
		filtered = append(filtered, it)
	}
	sort.SliceStable(filtered, func(i, j int) bool { return fmt.Sprint(filtered[i]["at"]) > fmt.Sprint(filtered[j]["at"]) })
	page, next, total, _ := paginateSlice(filtered, r)
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": page, "nextCursor": next, "total": total})
}

func eventMessage(kind, code string) string {
	switch kind {
	case "auth_ok":
		return "控制认证成功"
	case "auth_failed":
		return "认证失败（" + code + "）"
	case "auth_busy":
		return "重复设备身份被拒绝（DEVICE_BUSY）"
	case "probe_ok":
		return "测试连接成功（PROBE）"
	case "control_closed":
		return "控制连接关闭（" + code + "）"
	}
	return kind + " " + code
}

// ---- alerts / maintenance / operations ----

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	s.ensureFreshSample()
	p := s.store.Current()
	q := r.URL.Query()
	alerts := s.telemetry.Alerts(q.Get("status"), q.Get("severity"), 200)
	out := []telemetry.Alert{}
	visibleEntryIDs := map[string]bool{}
	for i := range p.Entries {
		if entryVisible(ac.Account, p, &p.Entries[i]) {
			visibleEntryIDs[p.Entries[i].ID] = true
		}
	}
	for _, a := range alerts {
		if isSystemAdmin(ac.Account) {
			out = append(out, a)
			continue
		}
		switch {
		case strings.HasPrefix(a.Target, "device:"):
			if _, ok := deviceVisible(ac.Account, p, strings.TrimPrefix(a.Target, "device:")); ok {
				out = append(out, a)
			}
		case strings.HasPrefix(a.Target, "entry:"):
			if visibleEntryIDs[strings.TrimPrefix(a.Target, "entry:")] {
				out = append(out, a)
			}
		case strings.HasPrefix(a.Target, "usage:") || strings.HasPrefix(a.Target, "node"):
			// global capacity alerts hidden from restricted accounts
		default:
			out = append(out, a)
		}
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": out, "activeCount": len(out)})
}

func (s *Server) handleAlertRules(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": s.store.Current().AlertRules})
}

func (s *Server) handleChannels(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	type ch struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	out := []ch{{ID: "inapp", Name: "站内通知", Kind: "inapp"}}
	for _, c := range s.telemetry.Channels() {
		out = append(out, ch{ID: c.ID, Name: c.Name, Kind: "https-webhook"})
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": out, "note": "目标地址与签名密钥由受保护的主机配置提供，浏览器不可任意指定"})
}

func (s *Server) handleDeliveries(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	list := s.telemetry.Deliveries(200)
	if isSystemAdmin(ac.Account) {
		s.writeJSON(w, r, http.StatusOK, map[string]any{"items": list})
		return
	}
	// Filter deliveries of alerts visible to the account.
	visibleAlert := map[string]bool{}
	p := s.store.Current()
	for _, a := range s.telemetry.Alerts("", "", 200) {
		switch {
		case strings.HasPrefix(a.Target, "device:"):
			if _, ok := deviceVisible(ac.Account, p, strings.TrimPrefix(a.Target, "device:")); ok {
				visibleAlert[a.ID] = true
			}
		case strings.HasPrefix(a.Target, "entry:"):
			if entryVisible(ac.Account, p, p.EntryByID(strings.TrimPrefix(a.Target, "entry:"))) {
				visibleAlert[a.ID] = true
			}
		case strings.HasPrefix(a.Target, "usage:") || strings.HasPrefix(a.Target, "node"):
		default:
			visibleAlert[a.ID] = true
		}
	}
	out := []telemetry.Delivery{}
	for _, d := range list {
		if visibleAlert[d.AlertID] {
			out = append(out, d)
		}
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleMaintenance(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	now := s.now()
	out := []map[string]any{}
	for i := range p.Maintenance {
		m := p.Maintenance[i]
		if !maintenanceTargetInScope(ac.Account, p, m.Scope, m.Target) && !(m.Scope == "node" && canRead(ac.Account)) {
			continue
		}
		if m.Scope == "node" && !isSystemAdmin(ac.Account) {
			// Keep node maintenance visible without exposing global counts.
		}
		status := "upcoming"
		st, _ := policy.ParseTime(m.StartsAt)
		en, _ := policy.ParseTime(m.EndsAt)
		if !now.Before(st) && now.Before(en) {
			status = "active"
		} else if !now.Before(en) {
			status = "ended"
			if s.store.WindowResult(m) == "held" {
				status = "held"
			}
		}
		out = append(out, map[string]any{
			"id": m.ID, "scope": m.Scope, "target": m.Target, "startsAt": m.StartsAt, "endsAt": m.EndsAt,
			"timezone": m.Timezone, "reason": m.Reason, "owner": m.Owner, "drain": m.Drain,
			"timeoutPolicy": m.TimeoutPolicy, "silenceAlerts": m.SilenceAlerts,
			"createdBy": m.CreatedBy, "createdAt": m.CreatedAt, "status": status,
		})
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) operationVisible(acc Account, op *Operation) bool {
	if op == nil {
		return false
	}
	if isSystemAdmin(acc) || acc.Role == RoleAuditor {
		return true
	}
	return op.RequestedBy == acc.Username
}

func (s *Server) handleOperations(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	key := strings.TrimSpace(r.URL.Query().Get("key"))
	if key != "" {
		now := s.now()
		s.mu.Lock()
		rec := s.idem[key]
		var opID string
		var replay map[string]any
		if rec != nil && now.Before(rec.ExpiresAt) && rec.UserID == ac.Account.ID {
			replay = copyMap(rec.Body)
			opID, _ = replay["operationId"].(string)
			if opID == "" {
				opID, _ = replay["changeId"].(string)
			}
		}
		s.mu.Unlock()
		if rec == nil || !now.Before(rec.ExpiresAt) || rec.UserID != ac.Account.ID {
			s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "no operation found for this idempotency key", "", "")
			return
		}
		if opID != "" {
			if op := s.getOperation(opID); op != nil && s.operationVisible(ac.Account, op) {
				s.writeJSON(w, r, http.StatusOK, map[string]any{"operation": op, "result": replay})
				return
			}
		}
		s.writeJSON(w, r, http.StatusOK, map[string]any{"result": replay})
		return
	}
	s.mu.Lock()
	ids := append([]string(nil), s.opOrder...)
	s.mu.Unlock()
	items := []*Operation{}
	for i := len(ids) - 1; i >= 0; i-- {
		op := s.getOperation(ids[i])
		if op == nil || !s.operationVisible(ac.Account, op) {
			continue
		}
		if st := r.URL.Query().Get("status"); st != "" && op.Status != st {
			continue
		}
		items = append(items, op)
	}
	page, next, total, _ := paginateSlice(items, r)
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": page, "nextCursor": next, "total": total})
}

func (s *Server) getOperation(id string) *Operation {
	s.mu.Lock()
	defer s.mu.Unlock()
	op := s.operations[id]
	if op == nil {
		return nil
	}
	cp := *op
	cp.Targets = append([]string(nil), op.Targets...)
	cp.Items = append([]OperationItem(nil), op.Items...)
	return &cp
}

func (s *Server) handleOperationDetail(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	op := s.getOperation(r.PathValue("id"))
	if op == nil || !s.operationVisible(ac.Account, op) {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "operation not found", "", "")
		return
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"id": op.ID, "kind": op.Kind, "type": op.Type, "action": op.Action, "status": op.Status,
		"requestedBy": op.RequestedBy, "approvedBy": op.ApprovedBy, "reason": op.Reason,
		"targets": op.Targets, "items": op.Items, "createdAt": op.CreatedAt,
		"startedAt": op.StartedAt, "finishedAt": op.FinishedAt, "canCancel": op.CanCancel,
		"error": op.Error, "relatedId": op.RelatedID, "verification": op.Verification,
		"requestId": op.RequestID,
	})
}

func (s *Server) handleOperationCancel(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !s.writesGuard(w, r) {
		return
	}
	id := r.PathValue("id")
	op := s.getOperation(id)
	if op == nil || !s.operationVisible(ac.Account, op) {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "operation not found", "", "")
		return
	}
	if !op.CanCancel || (op.Status != "queued" && op.Status != "pending" && op.Status != "pending_approval") {
		s.writeError(w, r, http.StatusConflict, "NOT_CANCELABLE", "operation is not in a cancellable state", "", "")
		return
	}
	s.mu.Lock()
	stored := s.operations[id]
	if stored != nil {
		stored.Status = "canceled"
		stored.FinishedAt = s.now().UTC()
		stored.CanCancel = false
	}
	s.mu.Unlock()
	op.Status = "canceled"
	op.FinishedAt = s.now().UTC()
	_, _ = s.audit.Append(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "operation.cancel",
		OperationID: op.ID, Result: "success", RequestID: requestIDFrom(r),
	})
	s.writeJSON(w, r, http.StatusOK, map[string]any{"operation": op})
}

// ---- diagnostics ----

type diagCheck struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // pass | fail | unverified
	At       string `json:"at"`
	Evidence string `json:"evidence"`
	Next     string `json:"next,omitempty"`
}

func (s *Server) handleDiagnosticsCheck(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	if err := hasOnlyKeys(m, "targetType", "target"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	var targetType, target string
	_ = decodeField(m, "targetType", &targetType, false)
	if err := decodeField(m, "target", &target, true); err != nil || strings.TrimSpace(target) == "" {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "target is required", "target", "")
		return
	}
	res, aerr := s.runDiagnostics(ac.Account, targetType, strings.TrimSpace(target))
	if aerr != nil {
		s.writeAPIError(w, r, aerr)
		return
	}
	s.writeJSON(w, r, http.StatusOK, res)
}

func (s *Server) handleDiagnosticsPackage(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	if err := hasOnlyKeys(m, "targetType", "target"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	var targetType, target string
	_ = decodeField(m, "targetType", &targetType, false)
	_ = decodeField(m, "target", &target, true)
	if strings.TrimSpace(target) == "" {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "target is required", "target", "")
		return
	}
	res, aerr := s.runDiagnostics(ac.Account, targetType, strings.TrimSpace(target))
	if aerr != nil {
		s.writeAPIError(w, r, aerr)
		return
	}
	now := s.now().UTC()
	qn, pn, an := s.appTotals()
	pkg := map[string]any{
		"kind": "yeebox-diagnostics", "sanitized": true, "generatedAt": now.Format(time.RFC3339),
		"version": s.version, "protocol": "YB/1", "policyVersion": s.store.Version(),
		"target": res["target"], "summary": res["summary"], "checks": res["checks"],
		"resources": map[string]any{"activeSessions": an, "pendingSessions": pn, "queued": qn, "handshakeSlots": s.appHandshakeSlots()},
		"missingItems": []string{
			"未包含原始配置、证书私钥、业务内容、完整日志和主机环境变量",
			"对端 IP 已脱敏，控制标识与票据已排除",
		},
	}
	_, _ = s.audit.Append(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "diagnostics.export",
		Target: "diagnostics", Reason: "download sanitized diagnostics package", Result: "success", RequestID: requestIDFrom(r),
	})
	w.Header().Set("Content-Disposition", `attachment; filename="yeebox-diagnostics-`+now.Format("20060102T150405Z")+`.json"`)
	s.writeJSON(w, r, http.StatusOK, pkg)
}

func (s *Server) appHandshakeSlots() int {
	if s.app == nil {
		return 0
	}
	return s.app.DeviceHandshakeSlotsInUse()
}

func (s *Server) runDiagnostics(acc Account, targetType, target string) (map[string]any, *apiError) {
	p := s.store.Current()
	now := s.now()
	if targetType == "" || targetType == "auto" {
		switch {
		case strings.HasPrefix(target, "s_") || strings.HasPrefix(target, "q_"):
			targetType = "connection"
		case strings.HasPrefix(target, "op_") || strings.HasPrefix(target, "chg_") || strings.HasPrefix(target, "pv_") || strings.HasPrefix(target, "ap_"):
			targetType = "operation"
		case isNumeric(target):
			targetType = "port"
		default:
			if p.DeviceByID(target) != nil {
				targetType = "device"
			} else if p.EntryByID(target) != nil {
				targetType = "entry"
			} else {
				// search entry name/rule id
				for i := range p.Entries {
					if p.Entries[i].Name == target || p.Entries[i].RuleID == target {
						targetType = "entry"
						target = p.Entries[i].ID
						break
					}
				}
			}
		}
	}
	deviceID, entryID, ruleID, port := "", "", "", 0
	var extraChecks []diagCheck
	var op *Operation
	switch targetType {
	case "device":
		d, ok := deviceVisible(acc, p, target)
		if !ok {
			return nil, &apiError{Status: 404, Code: "NOT_FOUND", Message: "device not found"}
		}
		deviceID = d.ID
	case "entry":
		e := p.EntryByID(target)
		if !entryVisible(acc, p, e) {
			return nil, &apiError{Status: 404, Code: "NOT_FOUND", Message: "entry not found"}
		}
		entryID, deviceID, ruleID, port = e.ID, e.DeviceID, e.RuleID, e.RemotePort
	case "rule":
		// target "device/rule" or rule id with optional deviceId query omitted
		if parts := strings.SplitN(target, "/", 2); len(parts) == 2 {
			deviceID, ruleID = parts[0], parts[1]
		} else {
			deviceID = target
		}
		d, ok := deviceVisible(acc, p, deviceID)
		if !ok {
			return nil, &apiError{Status: 404, Code: "NOT_FOUND", Message: "rule target not found"}
		}
		deviceID = d.ID
		for i := range p.Entries {
			if p.Entries[i].DeviceID == deviceID && (ruleID == "" || p.Entries[i].RuleID == ruleID) {
				entryID, ruleID, port = p.Entries[i].ID, p.Entries[i].RuleID, p.Entries[i].RemotePort
				break
			}
		}
	case "port":
		n, err := strconv.Atoi(target)
		if err != nil || n < 1 || n > 65535 {
			return nil, &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "port must be 1..65535"}
		}
		port = n
		e := p.EntryByID("")
		for i := range p.Entries {
			if p.Entries[i].RemotePort == n {
				e = &p.Entries[i]
				break
			}
		}
		if e != nil {
			if !entryVisible(acc, p, e) {
				return nil, &apiError{Status: 404, Code: "NOT_FOUND", Message: "port not visible"}
			}
			entryID, deviceID, ruleID = e.ID, e.DeviceID, e.RuleID
		}
		_ = e
	case "connection":
		if s.app != nil {
			if si, ok := s.app.LiveSession(target); ok {
				d, ok := deviceVisible(acc, p, si.DeviceID)
				if !ok {
					return nil, &apiError{Status: 404, Code: "NOT_FOUND", Message: "connection not found"}
				}
				deviceID, ruleID, port = d.ID, si.RuleID, si.RemotePort
			} else {
				for _, h := range s.app.ConnectionHistory(500) {
					if h.Ref == target || h.ID == target {
						d, ok := deviceVisible(acc, p, h.DeviceID)
						if !ok {
							return nil, &apiError{Status: 404, Code: "NOT_FOUND", Message: "connection not found"}
						}
						deviceID, ruleID, port = d.ID, h.RuleID, h.RemotePort
						break
					}
				}
			}
		}
		if deviceID == "" {
			return nil, &apiError{Status: 404, Code: "NOT_FOUND", Message: "connection not found"}
		}
	case "operation":
		op = s.getOperation(target)
		if op == nil {
			// pending/change audit lookup
			if pc := s.pending[target]; pc != nil {
				if !s.operationVisible(acc, &Operation{RequestedBy: pc.Requester}) {
					return nil, &apiError{Status: 404, Code: "NOT_FOUND", Message: "operation not found"}
				}
				extraChecks = append(extraChecks, diagCheck{Name: "operation", Status: "pass", At: fmtTime(now), Evidence: fmt.Sprintf("待审批变更 %s（%s）", pc.ID, pc.Type), Next: "等待审批或撤回"})
				// try resolve device from request
				if pc.Request != nil {
					if d := p.DeviceByID(pc.Request.DeviceID); d != nil && inGroupScope(acc, d.GroupID) {
						deviceID = d.ID
					}
					if e := p.EntryByID(pc.Request.EntryID); entryVisible(acc, p, e) {
						entryID, deviceID = e.ID, e.DeviceID
					}
				}
			} else {
				return nil, &apiError{Status: 404, Code: "NOT_FOUND", Message: "operation not found"}
			}
		} else {
			if !s.operationVisible(acc, op) {
				return nil, &apiError{Status: 404, Code: "NOT_FOUND", Message: "operation not found"}
			}
			extraChecks = append(extraChecks, diagCheck{Name: "operation", Status: map[bool]string{true: "pass", false: "fail"}[op.Status == "succeeded" || op.Status == "partial_success"], At: fmtTime(op.FinishedAt), Evidence: fmt.Sprintf("操作 %s 状态 %s%s", op.ID, op.Status, op.Error), Next: "查看操作任务明细"})
		}
	default:
		return nil, &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "targetType must be device, rule, entry, port, connection, operation or auto"}
	}
	checks := []diagCheck{}
	add := func(name, status, evidence, next string) {
		checks = append(checks, diagCheck{Name: name, Status: status, At: fmtTime(now), Evidence: evidence, Next: next})
	}
	// Certificates (access cert expiry affects all devices).
	if s.app != nil {
		if cfg := s.app.CurrentConfig(); cfg != nil && cfg.Certificate != nil && cfg.Certificate.Leaf != nil {
			leaf := cfg.Certificate.Leaf
			if now.After(leaf.NotAfter) {
				add("access_certificate", "fail", "接入证书已过期："+leaf.NotAfter.UTC().Format(time.RFC3339), "在主机更新接入证书并重载")
			} else if leaf.NotAfter.Sub(now) < 7*24*time.Hour {
				add("access_certificate", "fail", "接入证书将在 7 天内到期："+leaf.NotAfter.UTC().Format(time.RFC3339), "尽快续期并重载")
			} else {
				add("access_certificate", "pass", "接入证书有效至 "+leaf.NotAfter.UTC().Format(time.RFC3339), "")
			}
		} else {
			add("access_certificate", "unverified", "无法读取接入证书状态", "检查主机配置")
		}
	} else {
		add("access_certificate", "unverified", "中继应用未初始化", "")
	}
	if deviceID != "" {
		d := p.DeviceByID(deviceID)
		controls := s.buildControlViews()
		ctrl := controls[deviceID]
		hist := []deviceHistoryAlias{}
		if s.app != nil {
			for _, h := range s.app.DeviceHistory(deviceID) {
				hist = append(hist, deviceHistoryAlias{At: h.At, Kind: h.Kind, Code: h.Code, Firmware: h.Firmware})
			}
		}
		// Authorization.
		switch authStatusOf(d, now) {
		case "disabled":
			add("authorization", "fail", "设备授权已停用", "启用授权并等待设备重新认证")
		case "expired":
			add("authorization", "fail", "设备授权已于 "+d.ExpiresAt+" 过期", "续期后设备重新认证")
		case "expiring":
			add("authorization", "fail", "设备授权即将到期："+d.ExpiresAt, "提前续期")
		default:
			add("authorization", "pass", "设备授权有效至 "+d.ExpiresAt, "")
		}
		// Credentials.
		if len(d.TokenSlots) == 0 {
			add("credentials", "fail", "设备没有已登记凭据槽位", "使用 token new 生成摘要并通过凭据流程登记")
		} else if len(d.TokenSlots) == 1 {
			add("credentials", "pass", fmt.Sprintf("1 个凭据槽位（%s）；轮换前可先加入备用摘要", d.TokenSlots[0].ID), "")
		} else {
			add("credentials", "pass", fmt.Sprintf("%d 个凭据槽位，可在不中断传输的情况下轮换", len(d.TokenSlots)), "")
		}
		// Auth failures / busy.
		authFails, busy := 0, 0
		for _, h := range hist {
			if h.Kind == "auth_failed" {
				authFails++
			}
			if h.Kind == "auth_busy" {
				busy++
			}
		}
		if busy > 0 && ctrl != nil {
			add("duplicate_identity", "fail", "出现重复设备身份 DEVICE_BUSY 记录", "排查重复设备身份；不要用匿名探测挤掉健康连接")
		} else if busy > 0 {
			add("duplicate_identity", "unverified", "历史中存在 DEVICE_BUSY 记录", "核对是否有两台设备使用相同设备 ID")
		} else {
			add("duplicate_identity", "pass", "未发现重复设备身份冲突", "")
		}
		if authFails > 0 && ctrl == nil {
			add("authentication", "fail", fmt.Sprintf("最近认证失败 %d 次", authFails), "核对设备时钟、域名、令牌摘要和授权期限")
		} else if ctrl != nil {
			add("authentication", "pass", fmt.Sprintf("控制连接在线，认证固件 %s，最近心跳 %s", ctrl.Firmware, fmtTime(ctrl.LastPing)), "")
		} else {
			add("authentication", "unverified", "未找到认证成功记录", "核对设备是否已启用并指向本节点")
		}
		// Control heartbeat.
		_, bound := s.deviceBinding(d)
		switch deviceControlState(d, ctrl, bound, now) {
		case "online":
			add("control_heartbeat", "pass", "心跳正常（最近 "+fmtTime(ctrl.LastPing)+"）", "")
		case "heartbeat_paused":
			add("control_heartbeat", "fail", "心跳暂停超过阈值，已停止派发新接入", "检查设备到节点的网络链路")
		case "pending_binding":
			add("control_heartbeat", "unverified", "设备尚未完成首次绑定", "请将设备令牌配置到 ESP32 并等待首次上线")
		case "offline":
			last := "无认证记录"
			if len(hist) > 0 {
				for i := len(hist) - 1; i >= 0; i-- {
					if hist[i].Kind == "control_closed" || hist[i].Kind == "auth_ok" {
						last = fmt.Sprintf("%s %s", hist[i].Kind, hist[i].Code)
						break
					}
				}
			}
			add("control_heartbeat", "fail", "设备离线；最近记录："+last, "核对设备网络、时钟与节点地址")
		}
		// Rules and listeners.
		rulesForDevice := []map[string]any{}
		failedRules := 0
		if s.app != nil {
			for _, rs := range s.app.RulesSnapshot() {
				if rs.DeviceID != deviceID {
					continue
				}
				rulesForDevice = append(rulesForDevice, map[string]any{"ruleId": rs.RuleID, "port": rs.RemotePort, "code": rs.Code, "boundPort": rs.BoundPort, "started": rs.ListenerStarted, "gen": rs.Gen, "rev": rs.Rev})
				if rs.Code != "OK" || !rs.ListenerStarted {
					failedRules++
				}
			}
		}
		if len(rulesForDevice) == 0 {
			if ctrl != nil {
				add("rule_sync", "fail", "控制在线但尚未收到有效 RULE_SYNC 快照", "检查设备本地规则是否启用并已完成换网复核")
			} else {
				add("rule_sync", "unverified", "设备离线，没有当前规则快照", "设备重新上线后查看规则")
			}
		} else if failedRules > 0 {
			add("rule_sync", "fail", fmt.Sprintf("%d 条规则失败或监听未启动", failedRules), "查看具体规则码并修复端口占用或授权范围")
		} else {
			add("rule_sync", "pass", fmt.Sprintf("%d 条规则已同步并监听", len(rulesForDevice)), "")
		}
		// Listener details.
		if s.app != nil && port > 0 {
			foundListener := false
			for _, li := range s.app.Listeners() {
				if li.Route.DeviceID == deviceID && li.Route.Port == port {
					foundListener = true
					if li.Started {
						add("listener", "pass", fmt.Sprintf("端口 %d 已监听（绑定 %s）", port, li.BindAddr), "")
					} else {
						add("listener", "fail", fmt.Sprintf("端口 %d 已绑定但尚未开始接受连接", port), "")
					}
				}
			}
			if !foundListener {
				status := "unverified"
				ev := fmt.Sprintf("端口 %d 当前没有监听实例", port)
				next := "检查规则结果、端口占用与维护状态"
				for _, rs := range s.app.RulesSnapshot() {
					if rs.DeviceID == deviceID && rs.RemotePort == port {
						if rs.Code == "PORT_IN_USE" || rs.Code == "LISTENER_FAILED" {
							status = "fail"
							ev = fmt.Sprintf("端口 %d 绑定失败：%s", port, rs.Code)
						} else if rs.Code == "PORT_DENIED" {
							status = "fail"
							ev = fmt.Sprintf("端口 %d 被节点策略拒绝（PORT_DENIED）", port)
							next = "核对入口预约、设备端口段与保留端口"
						} else if rs.Code == "ACL_DENIED" {
							status = "fail"
							ev = fmt.Sprintf("规则来源超出设备授权（ACL_DENIED）")
						}
					}
				}
				add("listener", status, ev, next)
			}
		}
		// Block/maintenance affecting entries.
		if s.app != nil {
			for i := range p.Entries {
				e := &p.Entries[i]
				if e.DeviceID != deviceID {
					continue
				}
				if entryID != "" && e.ID != entryID {
					continue
				}
				allowed, code := s.store.Engine().CheckAdmission(e.DeviceID, e.RuleID, e.RemotePort, netip.MustParseAddr("203.0.113.250"), now)
				if !allowed && (code == "ENTRY_PAUSED" || code == "MAINTENANCE") {
					// only informational; actual peer may differ for blocks/ACL
					add("entry_gate:"+e.Name, "fail", "入口当前拒绝新接入："+code, "检查暂停/维护窗口或等待结束")
				}
			}
		}
		// ACL inspection: rules allowed sources exceeding device auth or recent ACL code.
		aclDrops := 0
		if s.app != nil {
			for _, h := range s.app.ConnectionHistory(500) {
				if h.DeviceID == deviceID && (h.Code == "ACL_DENIED" || h.Code == "BLOCKED") {
					aclDrops++
				}
			}
		}
		if aclDrops > 0 {
			add("acl_rejections", "unverified", fmt.Sprintf("最近连接记录中有 %d 次 ACL/封禁拒绝", aclDrops), "使用准入模拟器定位来源限制，避免直接放宽整个白名单")
		}
		// Recent close reasons for slowness.
		closeReasons := map[string]int{}
		if s.app != nil {
			for _, h := range s.app.ConnectionHistory(500) {
				if h.DeviceID == deviceID {
					closeReasons[h.Code]++
				}
			}
		}
		if len(closeReasons) > 0 {
			parts := []string{}
			for k, v := range closeReasons {
				parts = append(parts, fmt.Sprintf("%s=%d", k, v))
			}
			sort.Strings(parts)
			add("recent_close_reasons", "unverified", "最近关闭原因："+strings.Join(parts, ", "), "结合带宽、空闲超时与控制链路中断时间核对")
		}
	}
	checks = append(checks, extraChecks...)
	passN, failN, unvN := 0, 0, 0
	for _, c := range checks {
		switch c.Status {
		case "pass":
			passN++
		case "fail":
			failN++
		default:
			unvN++
		}
	}
	return map[string]any{
		"target": map[string]any{"type": targetType, "value": target, "deviceId": deviceID, "entryId": entryID, "ruleId": ruleID, "port": port},
		"summary": map[string]any{"pass": passN, "fail": failN, "unverified": unvN, "overall": func() string {
			if failN > 0 {
				return "fail"
			}
			if unvN > 0 {
				return "unverified"
			}
			return "pass"
		}()},
		"checks": checks, "checkedAt": fmtTime(now),
	}, nil
}

type deviceHistoryAlias struct {
	At       time.Time
	Kind     string
	Code     string
	Firmware string
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

var _ = telemetry.Alert{}
var _ = protocol.Capacity{}
