package admin

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"yeebox/server/internal/audit"
	"yeebox/server/internal/config"
	"yeebox/server/internal/policy"
)

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	acc := ac.Account
	perms := map[string]bool{
		"read": true, "manageDevices": canManageDevices(acc), "operate": canOperate(acc),
		"manageTemplates":   acc.Role == RoleSystemAdmin || acc.Role == RoleDeviceAdmin,
		"manageMaintenance": canManageMaintenance(acc), "manageAlerts": canManageAlerts(acc),
		"export": canExport(acc), "approve": canApprove(acc), "viewAudit": canViewAudit(acc),
		"moderateBlocks": canModerateBlocks(acc), "manageAccounts": canManageAccounts(acc),
		"manageNode": canManageNode(acc), "manageGroupsPools": isSystemAdmin(acc),
		"blockPermanent": isSystemAdmin(acc), "accessSets": isSystemAdmin(acc),
		"restore": isSystemAdmin(acc), "globalScope": isSystemAdmin(acc),
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"role": acc.Role, "groups": acc.Groups, "permissions": perms,
		"roles": allRoles(),
		"validation": map[string]any{
			"deviceIdPattern": "^[a-z0-9][a-z0-9_-]{0,31}$",
			"portRange":       "1024..65535", "maxPortRanges": 8, "maxSourceCidrs": 8,
			"maxTokenSlots": 2, "maxRules": 16, "maxSessionsPerDevice": 4,
			"nodeMaxSessions": "1..1024", "queueTimeoutMs": "0..2000",
			"idleTimeoutSec": "30..86400", "bandwidthKbps": "0 or 64..100000",
			"passwordLength": "12..128", "paginationMax": 100,
		},
		"modes":     map[string]string{"manage": "可写管理模式", "readOnly": "运维只读降级模式"},
		"timezones": []string{"UTC", "Asia/Shanghai", "Asia/Tokyo", "Europe/London", "America/New_York"},
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	s.ensureFreshSample()
	p := s.store.Current()
	now := s.now()
	controls := s.buildControlViews()
	live := s.liveLite()
	global := isSystemAdmin(ac.Account)

	// Scoped device stats.
	devTotal, devOnline, devPaused, devOffline, devDisabled := 0, 0, 0, 0, 0
	scopedDevices := []policy.Device{}
	scopedDeviceIDs := map[string]bool{}
	offlineDevices := []map[string]any{}
	pausedDevices := []map[string]any{}
	for i := range p.Devices {
		d := &p.Devices[i]
		if !inGroupScope(ac.Account, d.GroupID) {
			continue
		}
		scopedDevices = append(scopedDevices, *d)
		scopedDeviceIDs[d.ID] = true
		devTotal++
		_, bound := s.deviceBinding(d)
		switch deviceControlState(d, controls[d.ID], bound, now) {
		case "online":
			devOnline++
		case "heartbeat_paused":
			devPaused++
			devOnline++
			pausedDevices = append(pausedDevices, map[string]any{"id": d.ID, "displayName": d.DisplayName, "firmware": deviceFirmware(controls[d.ID]), "lastHeartbeat": fmtTime(controls[d.ID].LastPing)})
		case "disabled", "expired":
			devDisabled++
		case "pending_binding":
			// Unbound enabled domain devices have never connected yet; do not
			// count them as offline alerts.
		default:
			devOffline++
			if d.Enabled && authStatusOf(d, now) != "expired" {
				offlineDevices = append(offlineDevices, map[string]any{"id": d.ID, "displayName": d.DisplayName, "lastHeartbeat": ""})
			}
		}
	}

	// Entries and affected services.
	entriesOut := []map[string]any{}
	affected := []map[string]any{}
	entryTotal, entryListening, entryFailed, entryPaused := 0, 0, 0, 0
	hist := s.historyLites()
	for i := range p.Entries {
		e := &p.Entries[i]
		if !entryVisible(ac.Account, p, e) {
			continue
		}
		ev := s.entryView(ac.Account, r, p, e, nil, hist, live, now, controls)
		entryTotal++
		switch ev["status"] {
		case "listening":
			entryListening++
		case "failed":
			entryFailed++
		case "paused":
			entryPaused++
		}
		if ev["status"] == "paused" {
			continue
		}
		if ev["status"] != "listening" {
			reason := "等待设备同步"
			if ev["status"] == "failed" {
				reason = "绑定失败或监听异常"
				if obs, ok := ev["observed"].(map[string]any); ok {
					if c, _ := obs["code"].(string); c != "" {
						reason = c
					}
				}
			} else if ev["status"] == "syncing" {
				reason = "同步/绑定中"
			}
			item := map[string]any{
				"entryId": e.ID, "name": e.Name, "deviceId": e.DeviceID, "ruleId": e.RuleID,
				"remotePort": e.RemotePort, "status": ev["status"], "reason": reason,
				"updatedAt": ev["updatedAt"],
			}
			affected = append(affected, item)
			entriesOut = append(entriesOut, item)
		}
	}

	// Sessions / traffic.
	qn, pn, an := s.appTotals()
	var activeSessions, pendingSessions, queuedSessions int
	if global {
		activeSessions, pendingSessions, queuedSessions = an, pn, qn
	} else {
		for _, si := range live {
			if !scopedDeviceIDs[si.DeviceID] {
				continue
			}
			switch si.State {
			case "active":
				activeSessions++
			case "pending", "binding":
				pendingSessions++
			case "queued":
				queuedSessions++
			}
		}
	}
	samples := s.telemetry.Samples()
	var lastSample *sampleLite
	if len(samples) > 0 {
		sm := samples[len(samples)-1]
		lastSample = &sampleLite{At: sm.At, RateUpBps: sm.RateUpBps, RateDownBps: sm.RateDownBps, Active: sm.Active, Queued: sm.Queued, DataGap: sm.DataGap}
	}

	// Expiring certificates within 7 days (global info only for sysadmin).
	expiringCerts := []map[string]any{}
	if global {
		expiringCerts = s.expiringCerts(now, 7)
	}
	// Todo items.
	todos := []map[string]any{}
	if len(affected) > 0 {
		todos = append(todos, map[string]any{"kind": "affected_entries", "count": len(affected), "label": "受影响入口", "route": "/entries?status=failed"})
	}
	if len(pausedDevices) > 0 {
		todos = append(todos, map[string]any{"kind": "heartbeat_paused", "count": len(pausedDevices), "label": "设备心跳暂停", "route": "/devices?status=heartbeat_paused"})
	}
	if len(offlineDevices) > 0 {
		todos = append(todos, map[string]any{"kind": "devices_offline", "count": len(offlineDevices), "label": "设备离线", "route": "/devices?status=offline"})
	}
	if len(expiringCerts) > 0 {
		todos = append(todos, map[string]any{"kind": "certificates_expiring", "count": len(expiringCerts), "label": "证书将在 7 天内到期", "route": "/certificates"})
	}
	activeAlerts := s.telemetry.ActiveCount()
	if global && activeAlerts > 0 {
		todos = append(todos, map[string]any{"kind": "alerts", "count": activeAlerts, "label": "活动告警", "route": "/alerts?status=firing"})
	}

	// Recent changes visible.
	recentChanges := []map[string]any{}
	s.mu.Lock()
	for i := len(s.changeHistory) - 1; i >= 0 && len(recentChanges) < 5; i-- {
		ch := s.changeHistory[i]
		if !global && !s.changeVisible(ac.Account, targetForChange(ch)) {
			continue
		}
		recentChanges = append(recentChanges, map[string]any{
			"id": ch.ID, "type": ch.Type, "reason": ch.Reason, "actor": ch.Actor,
			"status": ch.Status, "createdAt": ch.CreatedAt, "verification": ch.Verification,
		})
	}
	s.mu.Unlock()

	// Node health summary.
	nodeInfo := map[string]any{
		"displayName": p.Node.DisplayName, "environment": p.Node.Environment, "timezone": p.Node.Timezone,
		"policyVersion": p.Version, "restricted": !global,
	}
	if global {
		nodeInfo["healthy"] = true
		nodeInfo["mode"] = s.cfg.Mode
		nodeInfo["accessCertificate"] = s.loadedAccessCertSummary()
		nodeInfo["adminCertificate"] = s.loadedAdminCertSummary()
	}

	// Trend.
	var trend any = nil
	if global {
		tr := s.telemetry.Traffic("1h", time.Time{}, time.Time{}, now)
		trend = map[string]any{"range": "1h", "summary": tr.Summary, "series": tr.Series}
	}

	out := map[string]any{
		"sampledAt": fmtTime(now), "refreshSec": 5, "policyVersion": p.Version, "etag": s.store.ETag(),
		"global": global,
		"todos":  todos, "restricted": !global,
		"devices": map[string]any{
			"total": devTotal, "online": devOnline, "paused": devPaused, "offline": devOffline, "disabled": devDisabled,
			"offlineList": offlineDevices, "pausedList": pausedDevices,
		},
		"entries": map[string]any{"total": entryTotal, "listening": entryListening, "failed": entryFailed, "paused": entryPaused},
		"sessions": map[string]any{
			"active": activeSessions, "pending": pendingSessions, "queued": queuedSessions,
			"maxSessions": func() any {
				if global {
					return p.Node.MaxSessions
				}
				return nil
			}(),
			"maxQueued": func() any {
				if global {
					return p.Node.MaxQueued
				}
				return nil
			}(),
		},
		"traffic": map[string]any{
			"latest": lastSample, "ratesVisible": global,
			"directionNote": "down 为客户端到设备，up 为设备到客户端",
		},
		"affectedEntries": affected, "entriesSample": entriesOut,
		"certificatesExpiring": expiringCerts,
		"node":                 nodeInfo, "recentChanges": recentChanges, "trend": trend,
	}
	s.writeJSON(w, r, http.StatusOK, out)
}

type sampleLite struct {
	At          time.Time `json:"at"`
	RateUpBps   float64   `json:"rateUpBps"`
	RateDownBps float64   `json:"rateDownBps"`
	Active      int       `json:"active"`
	Queued      int       `json:"queued"`
	DataGap     bool      `json:"dataGap,omitempty"`
}

func deviceFirmware(ctrl *controlView) string {
	if ctrl == nil {
		return ""
	}
	return ctrl.Firmware
}

func (s *Server) loadedAccessCertSummary() map[string]any {
	if s.app == nil {
		return map[string]any{"available": false}
	}
	cfg := s.app.CurrentConfig()
	if cfg == nil || cfg.Certificate == nil || cfg.Certificate.Leaf == nil {
		return map[string]any{"available": false}
	}
	leaf := cfg.Certificate.Leaf
	return map[string]any{"available": true, "fingerprint": FingerprintCert(leaf.Raw), "notAfter": fmtTime(leaf.NotAfter), "expired": s.now().After(leaf.NotAfter)}
}

func (s *Server) loadedAdminCertSummary() map[string]any {
	cert := s.cfg.CurrentCertificate()
	if cert == nil || cert.Leaf == nil {
		return map[string]any{"available": false}
	}
	leaf := cert.Leaf
	return map[string]any{"available": true, "fingerprint": FingerprintCert(leaf.Raw), "notAfter": fmtTime(leaf.NotAfter), "expired": s.now().After(leaf.NotAfter)}
}

func (s *Server) expiringCerts(now time.Time, withinDays int) []map[string]any {
	out := []map[string]any{}
	limit := now.Add(time.Duration(withinDays) * 24 * time.Hour)
	add := func(kind, name string, t time.Time) {
		if !t.IsZero() && !t.After(limit) {
			out = append(out, map[string]any{"kind": kind, "name": name, "notAfter": fmtTime(t), "daysRemaining": t.Sub(now).Hours() / 24, "expired": !t.After(now)})
		}
	}
	if s.app != nil {
		if cfg := s.app.CurrentConfig(); cfg != nil && cfg.Certificate != nil && cfg.Certificate.Leaf != nil {
			add("access_cert", "接入证书", cfg.Certificate.Leaf.NotAfter)
		}
	}
	if cert := s.cfg.CurrentCertificate(); cert != nil && cert.Leaf != nil {
		add("admin_cert", "管理证书", cert.Leaf.NotAfter)
	}
	return out
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	results := []map[string]any{}
	if q == "" {
		s.writeJSON(w, r, http.StatusOK, map[string]any{"query": q, "results": results})
		return
	}
	p := s.store.Current()
	add := func(typ, id, label, sub, route string) {
		results = append(results, map[string]any{"type": typ, "id": id, "label": label, "subtitle": sub, "route": route})
	}
	for i := range p.Devices {
		d := &p.Devices[i]
		if !inGroupScope(ac.Account, d.GroupID) {
			continue
		}
		b, _ := s.deviceBinding(d)
		hay := strings.ToLower(d.ID + " " + d.DisplayName + " " + b.DeviceID + " " + d.Mode + " " + strings.Join(d.Tags, " "))
		if strings.Contains(hay, q) {
			sub := d.ID
			if b.DeviceID != "" {
				sub = b.DeviceID
			}
			add("device", d.ID, d.DisplayName, sub, "/devices/"+d.ID)
		}
	}
	for i := range p.Entries {
		e := &p.Entries[i]
		if !entryVisible(ac.Account, p, e) {
			continue
		}
		hay := strings.ToLower(e.Name + " " + e.DeviceID + " " + e.RuleID + " " + strconvItoa(e.RemotePort))
		if strings.Contains(hay, q) {
			add("entry", e.ID, e.Name, e.DeviceID+" / "+e.RuleID+" / :"+strconvItoa(e.RemotePort), "/entries?entry="+e.ID)
		}
	}
	if s.app != nil {
		for _, rs := range s.app.RulesSnapshot() {
			d := p.DeviceByID(rs.DeviceID)
			if d == nil || !inGroupScope(ac.Account, d.GroupID) {
				continue
			}
			if rs.Domain {
				host := rs.Subdomain
				if rs.PublicHost != nil && *rs.PublicHost != "" {
					host = *rs.PublicHost
				}
				if strings.Contains(strings.ToLower(rs.RuleID+" "+rs.ServiceType+" "+rs.Subdomain+" "+host), q) {
					add("rule", rs.DeviceID+"/"+rs.RuleID, rs.RuleID, rs.DeviceID+" "+host, "/rules?deviceId="+rs.DeviceID)
				}
				continue
			}
			if strings.Contains(strings.ToLower(rs.RuleID+" "+strconvItoa(rs.RemotePort)), q) {
				add("rule", rs.DeviceID+"/"+rs.RuleID, rs.RuleID, rs.DeviceID+" :"+strconvItoa(rs.RemotePort), "/rules?deviceId="+rs.DeviceID)
			}
		}
	}
	if n := atoiSafe(q); n >= 1024 && n <= 65535 {
		add("port", strconvItoa(n), "端口 "+strconvItoa(n), "按端口查看授权、预约与监听", "/ports?port="+strconvItoa(n))
	}
	s.mu.Lock()
	for i := len(s.opOrder) - 1; i >= 0; i-- {
		op := s.operations[s.opOrder[i]]
		if op != nil && s.operationVisible(ac.Account, op) && strings.Contains(strings.ToLower(op.ID+" "+op.Type+" "+op.Action), q) {
			add("operation", op.ID, op.ID, op.Type+" "+op.Status, "/operations?id="+op.ID)
		}
	}
	s.mu.Unlock()
	if len(results) > 50 {
		results = results[:50]
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"query": q, "results": results})
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func atoiSafe(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return -1
		}
		n = n*10 + int(r-'0')
		if n > 1<<30 {
			return -1
		}
	}
	if len(s) == 0 {
		return -1
	}
	return n
}

func (s *Server) handleNode(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	host := s.store.Host()
	now := s.now()
	base := map[string]any{
		"displayName": p.Node.DisplayName, "environment": p.Node.Environment, "owner": p.Node.Owner,
		"domain": p.Node.Domain, "timezone": p.Node.Timezone,
		"version": s.version, "protocol": "YB/1", "policyVersion": p.Version, "etag": s.store.ETag(),
		"mode": s.cfg.Mode, "restricted": !isSystemAdmin(ac.Account),
	}
	if !isSystemAdmin(ac.Account) {
		base["note"] = "全局容量与节点策略仅系统管理员可见"
		s.writeJSON(w, r, http.StatusOK, base)
		return
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	diskPct := diskUsagePct(s.cfg.StateDir)
	interfacesUsed := 0
	if s.app != nil {
		interfacesUsed = len(s.app.Listeners())
	}
	hints := 0
	for _, d := range p.Devices {
		hints += d.MaxRules
	}
	diskMetric := map[string]any{"available": diskPct >= 0}
	if diskPct >= 0 {
		diskMetric["usedPct"] = diskPct
	}
	var sqliteVersion, journal string
	if err := s.db.QueryRow("SELECT sqlite_version(),journal_mode FROM pragma_journal_mode").Scan(&sqliteVersion, &journal); err == nil {
		base["storage"] = map[string]any{"engine": "SQLite", "version": sqliteVersion, "journal": strings.ToUpper(journal)}
	}
	base["host"] = map[string]any{
		"listen": host.Listen, "publicBind": host.PublicBind, "policyFile": host.PolicyFile,
		"hardCaps": map[string]any{"maxSessions": host.MaxSessions, "maxPending": host.MaxPending, "maxQueued": host.MaxQueued, "queueTimeoutMs": host.QueueTimeoutMs},
	}
	base["admin"] = map[string]any{"listen": s.cfg.Listen, "origin": s.cfg.Origin, "mode": s.cfg.Mode, "stateDir": s.cfg.StateDir}
	base["limits"] = p.Node
	base["resources"] = map[string]any{
		"fdBudget":  config.DescriptorBudget(len(p.Devices), hints, p.Node.MaxSessions, p.Node.MaxQueued) + 16,
		"fdUsed":    s.appHandshakeSlots() + interfacesUsed + func() int { q, pe, a := s.appTotals(); return q + pe + a }(),
		"listeners": interfacesUsed, "listenerCapacity": hints, "handshakeSlotsInUse": s.appHandshakeSlots(),
		"goroutines": runtime.NumGoroutine(), "heapAllocMiB": float64(mem.HeapAlloc) / (1024 * 1024),
		"disk": diskMetric, "policyVersion": p.Version,
	}
	base["startedAt"] = fmtTime(s.startedAt)
	base["uptimeSec"] = now.Sub(s.startedAt).Seconds()
	base["retention"] = p.Node.Retention
	base["certificates"] = map[string]any{
		"access": s.loadedAccessCertSummary(), "admin": s.loadedAdminCertSummary(),
		"expiring": s.expiringCerts(now, 30),
	}
	s.writeJSON(w, r, http.StatusOK, base)
}

type certInfo struct {
	Purpose       string         `json:"purpose"`
	Subject       string         `json:"subject,omitempty"`
	Issuer        string         `json:"issuer,omitempty"`
	Serial        string         `json:"serial,omitempty"`
	DNSNames      []string       `json:"dnsNames,omitempty"`
	IPs           []string       `json:"ips,omitempty"`
	NotBefore     string         `json:"notBefore,omitempty"`
	NotAfter      string         `json:"notAfter,omitempty"`
	Fingerprint   string         `json:"fingerprint,omitempty"`
	LoadedVersion string         `json:"loadedVersion,omitempty"`
	Status        string         `json:"status"`
	DaysRemaining int            `json:"daysRemaining,omitempty"`
	SourcePath    string         `json:"sourcePath,omitempty"`
	Candidate     *certCandidate `json:"candidate,omitempty"`
}

type certCandidate struct {
	Fingerprint string `json:"fingerprint"`
	NotAfter    string `json:"notAfter"`
	Differs     bool   `json:"differs"`
	Error       string `json:"error,omitempty"`
}

func certInfoFromLeaf(purpose string, leaf *x509.Certificate, path string, showPath bool, now time.Time) certInfo {
	if leaf == nil {
		return certInfo{Purpose: purpose, Status: "unavailable", SourcePath: func() string {
			if showPath {
				return path
			}
			return ""
		}()}
	}
	info := certInfo{
		Purpose: purpose, Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(),
		Serial: leaf.SerialNumber.String(), DNSNames: append([]string{}, leaf.DNSNames...),
		NotBefore: fmtTime(leaf.NotBefore), NotAfter: fmtTime(leaf.NotAfter),
		Fingerprint: FingerprintCert(leaf.Raw), LoadedVersion: FingerprintCert(leaf.Raw),
		Status: "valid", DaysRemaining: int(leaf.NotAfter.Sub(now).Hours() / 24),
	}
	for _, ip := range leaf.IPAddresses {
		info.IPs = append(info.IPs, ip.String())
	}
	if showPath {
		info.SourcePath = path
	}
	if now.After(leaf.NotAfter) {
		info.Status = "expired"
	} else if leaf.NotAfter.Sub(now) <= 30*24*time.Hour {
		info.Status = "expiring"
	}
	return info
}

func readCertFileLeaf(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, http.ErrNoLocation
	}
	return x509.ParseCertificate(block.Bytes)
}

func (s *Server) candidateCertInfo(path string, loaded *x509.Certificate, now time.Time) *certCandidate {
	if path == "" {
		return nil
	}
	leaf, err := readCertFileLeaf(path)
	if err != nil {
		return &certCandidate{Error: "candidate_unreadable"}
	}
	fp := FingerprintCert(leaf.Raw)
	diff := loaded == nil || FingerprintCert(loaded.Raw) != fp
	return &certCandidate{Fingerprint: fp, NotAfter: fmtTime(leaf.NotAfter), Differs: diff}
}

func (s *Server) handleCertificates(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	now := s.now()
	showPath := isSystemAdmin(ac.Account)
	out := []certInfo{}
	host := s.store.Host()
	var accessLeaf *x509.Certificate
	if s.app != nil {
		if cfg := s.app.CurrentConfig(); cfg != nil && cfg.Certificate != nil {
			accessLeaf = cfg.Certificate.Leaf
		}
	}
	accessPath := ""
	if host != nil {
		accessPath = host.CertFile
	}
	accInfo := certInfoFromLeaf("access", accessLeaf, accessPath, showPath, now)
	accInfo.Candidate = s.candidateCertInfo(accessPath, accessLeaf, now)
	out = append(out, accInfo)
	var adminLeaf *x509.Certificate
	if cert := s.cfg.CurrentCertificate(); cert != nil {
		adminLeaf = cert.Leaf
	}
	admInfo := certInfoFromLeaf("admin", adminLeaf, s.cfg.CertFile, showPath, now)
	admInfo.Candidate = s.candidateCertInfo(s.cfg.CertFile, adminLeaf, now)
	out = append(out, admInfo)
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"items": out, "restricted": !showPath,
		"note": "仅从预设路径重读证书；不通过浏览器查看或下载私钥",
	})
}

func (s *Server) handleAccounts(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canManageAccounts(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "system administrator required", "", "")
		return
	}
	list := s.accounts.List()
	items := make([]map[string]any, 0, len(list))
	for _, a := range list {
		items = append(items, map[string]any{
			"id": a.ID, "username": a.Username, "displayName": a.DisplayName, "role": a.Role,
			"groups": a.Groups, "disabled": a.Disabled,
			"pendingActivation": a.PendingActivation, "activationExpiresAt": a.ActivationExpiresAt,
			"lockedUntil": a.LockedUntil, "failedAttempts": a.FailedAttempts,
			"lastLoginAt": a.LastLoginAt, "createdAt": a.CreatedAt, "updatedAt": a.UpdatedAt,
			"activeSystemAdmin": a.IsActiveSystemAdmin(),
		})
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"items": items, "roles": allRoles(), "activeSystemAdmins": s.accounts.ActiveSystemAdminCount(),
		"currentAccountId": ac.Account.ID,
	})
}

func (s *Server) handleRoles(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	matrix := []map[string]any{
		{"capability": "运行状态、流量、普通事件", "system_admin": "全局", "device_admin": "范围内", "operator": "范围内", "viewer": "范围内", "auditor": "范围内"},
		{"capability": "登记、启停、凭据、入口和设备额度", "system_admin": "全局", "device_admin": "范围内且受限", "operator": "无", "viewer": "无", "auditor": "无"},
		{"capability": "暂停接入、断开会话、确认告警", "system_admin": "全局", "device_admin": "范围内", "operator": "范围内", "viewer": "无", "auditor": "无"},
		{"capability": "临时封禁", "system_admin": "全局", "device_admin": "范围内", "operator": "单IP最长1小时", "viewer": "无", "auditor": "无"},
		{"capability": "组额度、跨组端口池、规则模板", "system_admin": "全局", "device_admin": "组内模板", "operator": "无", "viewer": "无", "auditor": "无"},
		{"capability": "预约维护、配置告警、普通报表导出", "system_admin": "全局", "device_admin": "范围内", "operator": "范围内维护和报表", "viewer": "无", "auditor": "范围内报表"},
		{"capability": "审批受控操作", "system_admin": "可审批他人", "device_admin": "范围内有权执行的他人申请", "operator": "无", "viewer": "无", "auditor": "无"},
		{"capability": "永久封禁、节点策略、证书重载、恢复", "system_admin": "允许", "device_admin": "无", "operator": "无", "viewer": "无", "auditor": "无"},
		{"capability": "账户角色、跨组移交、通知目标授权", "system_admin": "允许", "device_admin": "无", "operator": "无", "viewer": "无", "auditor": "无"},
		{"capability": "审计、版本差异、合规导出", "system_admin": "全局", "device_admin": "范围内变更记录", "operator": "本人任务", "viewer": "无", "auditor": "范围内只读和审计导出"},
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"roles": allRoles(), "matrix": matrix})
}

func (s *Server) auditEntryVisible(acc Account, e audit.Entry) bool {
	if isSystemAdmin(acc) || acc.Role == RoleAuditor {
		return true
	}
	if acc.Role == RoleOperator {
		return e.Actor == acc.Username
	}
	if acc.Role == RoleDeviceAdmin {
		if e.Actor == acc.Username {
			return true
		}
		p := s.store.Current()
		for i := range p.Devices {
			d := &p.Devices[i]
			if !inGroupScope(acc, d.GroupID) {
				continue
			}
			if strings.Contains(e.Target, d.ID) || strings.Contains(e.Target, d.DisplayName) {
				return true
			}
			for j := range p.Entries {
				if p.Entries[j].DeviceID == d.ID && strings.Contains(e.Target, p.Entries[j].Name) {
					return true
				}
			}
		}
		return false
	}
	return false
}

func (s *Server) queryAuditFor(acc Account, f audit.Filter) ([]audit.Entry, int) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 1000
	}
	all := s.audit.Query(audit.Filter{
		From: f.From, To: f.To, Actor: f.Actor, Action: f.Action, Scope: f.Scope,
		Target: f.Target, Result: f.Result, Text: f.Text, Limit: 1000, Offset: 0,
	})
	filtered := make([]audit.Entry, 0, len(all))
	for _, e := range all {
		if s.auditEntryVisible(acc, e) {
			filtered = append(filtered, e)
		}
	}
	return filtered, len(filtered)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canViewAudit(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "role cannot view audit log", "", "")
		return
	}
	q := r.URL.Query()
	from, _ := policy.ParseTime(q.Get("from"))
	to, _ := policy.ParseTime(q.Get("to"))
	f := audit.Filter{
		From: from, To: to, Actor: q.Get("actor"), Action: q.Get("action"),
		Scope: q.Get("scope"), Target: q.Get("target"), Result: q.Get("result"),
		Text: q.Get("text"),
	}
	items, total := s.queryAuditFor(ac.Account, f)
	offset := decodeCursor(q.Get("cursor"))
	limit := limitParam(r)
	if offset > len(items) {
		offset = len(items)
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	next := ""
	if end < len(items) {
		next = encodeCursor(end)
	}
	page := items[offset:end]
	if page == nil {
		page = []audit.Entry{}
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"items": page, "nextCursor": next, "total": total, "degraded": s.audit.Degraded(),
		"lastError": s.audit.LastError(),
	})
}

func (s *Server) handleBackups(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !isSystemAdmin(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "system administrator required", "", "")
		return
	}
	p := s.store.Current()
	versions := s.store.Versions()
	backups := s.store.ListBackups()
	var lastBackup any
	if len(backups) > 0 {
		lastBackup = backups[0]
	}
	lastRestore := any(nil)
	audits := s.audit.Query(audit.Filter{Action: "change.apply", Limit: 50})
	for _, a := range audits {
		if strings.HasPrefix(a.Target, "backup:") && a.Result != "intent" {
			lastRestore = map[string]any{"at": a.At, "actor": a.Actor, "result": a.Result, "reason": a.Reason, "afterVersion": a.AfterVersion}
			break
		}
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"versions": versions, "backups": backups, "currentVersion": p.Version,
		"retention": p.Node.Retention, "lastBackup": lastBackup, "lastRestore": lastRestore,
		"drill": map[string]any{"lastDrillAt": "", "note": "整机恢复以受保护异机副本为准；本机备份仅按编号在服务端恢复"},
	})
}
