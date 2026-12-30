package admin

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"yeebox/server/internal/audit"
	"yeebox/server/internal/device"
	"yeebox/server/internal/policy"
)

type ExportRecord struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Format    string    `json:"format"`
	Filename  string    `json:"filename"`
	OwnerID   string    `json:"-"`
	OwnerName string    `json:"owner,omitempty"`
	Path      string    `json:"-"`
	Size      int64     `json:"size"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	From      string    `json:"from,omitempty"`
	To        string    `json:"to,omitempty"`
}

func csvSafe(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

func writeCSV(rows [][]string) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	for _, row := range rows {
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sanitizePolicyExport(p *policy.Policy) *policy.Policy {
	cp := p.Clone()
	if cp == nil {
		return nil
	}
	for i := range cp.Devices {
		cp.Devices[i].TokenSlots = []policy.TokenSlot{}
		cp.Devices[i].Enabled = false
		cp.Devices[i].RegisteredOnly = true
		cp.Devices[i].Owner = ""
	}
	return cp
}

func (s *Server) buildExport(acc Account, kind, format string, from, to time.Time) (filename, contentType string, data []byte, err error) {
	now := s.now().UTC()
	iso := now.Format("20060102T150405Z")
	p := s.store.Current()
	pRef := s.store.Host()
	_ = pRef
	switch kind {
	case "audit":
		if !canViewAudit(acc) {
			return "", "", nil, fmt.Errorf("role cannot export audit log")
		}
		all := s.audit.All(audit.Filter{From: from, To: to, Limit: 100000})
		items := make([]audit.Entry, 0, len(all))
		for _, e := range all {
			if s.auditEntryVisible(acc, e) {
				items = append(items, e)
			}
		}
		filename = "yeebox-audit-" + iso + "." + format
		if format == "json" {
			b, err := json.MarshalIndent(map[string]any{
				"kind": "audit", "generatedAt": now.Format(time.RFC3339), "from": fmtTime(from), "to": fmtTime(to),
				"count": len(items), "items": items,
			}, "", "  ")
			return filename, "application/json", append(b, '\n'), err
		}
		rows := [][]string{{"seq", "id", "at", "actor", "role", "action", "scope", "target", "result", "reason", "operationId", "requestId", "beforeVersion", "afterVersion", "targetCount", "error"}}
		for _, e := range items {
			rows = append(rows, []string{
				fmt.Sprint(e.Seq), e.ID, e.At, e.Actor, e.Role, e.Action, e.Scope, e.Target, e.Result,
				e.Reason, e.OperationID, e.RequestID, fmt.Sprint(e.BeforeVersion), fmt.Sprint(e.AfterVersion),
				fmt.Sprint(e.TargetCount), e.Error,
			})
		}
		b, err := writeCSV(rows)
		return filename, "text/csv; charset=utf-8", b, err
	case "policy":
		if !isSystemAdmin(acc) {
			return "", "", nil, fmt.Errorf("system administrator required for policy export")
		}
		if format != "json" {
			return "", "", nil, fmt.Errorf("policy export supports json only")
		}
		san := sanitizePolicyExport(p)
		filename = "yeebox-policy-export-" + iso + ".json"
		b, err := json.MarshalIndent(map[string]any{
			"kind": "yeebox-policy-export", "exportedAt": now.Format(time.RFC3339), "sanitized": true,
			"policy": san,
		}, "", "  ")
		return filename, "application/json", append(b, '\n'), err
	case "traffic":
		if from.IsZero() || to.IsZero() {
			// Default to retained 24h window ending now.
			to = now
			from = now.Add(-24 * time.Hour)
		}
		tr := s.telemetry.Traffic("custom", from, to, now)
		filename = "yeebox-traffic-" + iso + "." + format
		if format == "json" {
			out := map[string]any{"kind": "traffic", "generatedAt": now.Format(time.RFC3339), "from": fmtTime(from), "to": fmtTime(to), "summary": tr.Summary, "series": tr.Series, "directionNote": "bytesDown 客户端→设备；bytesUp 设备→客户端"}
			if !isSystemAdmin(acc) {
				usage, err := s.usageRows(acc, p, from, to, "", "", "")
				if err != nil {
					return "", "", nil, err
				}
				var up, down int64
				for _, v := range usage {
					up += v.up
					down += v.down
				}
				out["summary"] = map[string]any{"bytesUp": up, "bytesDown": down}
				out["series"] = []any{}
				out["restricted"] = true
			}
			b, err := json.MarshalIndent(out, "", "  ")
			return filename, "application/json", append(b, '\n'), err
		}
		rows := [][]string{{"start", "bytesUp", "bytesDown", "peakActive", "peakQueued", "pairAttempts", "pairFailures", "samples", "dataGap"}}
		if isSystemAdmin(acc) {
			for _, b := range tr.Series {
				rows = append(rows, []string{b.Start.UTC().Format(time.RFC3339), fmt.Sprint(b.BytesUp), fmt.Sprint(b.BytesDown), fmt.Sprint(b.PeakActive), fmt.Sprint(b.PeakQueued), fmt.Sprint(b.PairAttempts), fmt.Sprint(b.PairFailures), fmt.Sprint(b.Samples), fmt.Sprint(b.DataGap)})
			}
		}
		b, err := writeCSV(rows)
		return filename, "text/csv; charset=utf-8", b, err
	case "connections":
		return s.buildConnectionExport(acc, format, from, to, iso)
	case "events":
		return s.buildEventExport(acc, format, from, to, iso)
	default:
		return "", "", nil, fmt.Errorf("unsupported export kind %q", kind)
	}
}

func (s *Server) buildConnectionExport(acc Account, format string, from, to time.Time, iso string) (string, string, []byte, error) {
	p := s.store.Current()
	type row struct {
		Ref        string `json:"ref"`
		DeviceID   string `json:"deviceId"`
		RuleID     string `json:"ruleId"`
		RemotePort int    `json:"remotePort"`
		PeerIP     string `json:"peerIp"`
		PeerPort   int    `json:"peerPort"`
		AcceptedAt string `json:"acceptedAt"`
		ReadyAt    string `json:"readyAt,omitempty"`
		ClosedAt   string `json:"closedAt"`
		State      string `json:"stateAtClose"`
		Code       string `json:"code"`
		BytesUp    int64  `json:"bytesUp"`
		BytesDown  int64  `json:"bytesDown"`
		DurationMs int64  `json:"durationMs"`
	}
	rows := []row{}
	if s.app != nil {
		for _, h := range s.history(acc, p, from, to, "") {
			d := p.DeviceByID(h.DeviceID)
			if d == nil || !inGroupScope(acc, d.GroupID) {
				continue
			}
			if !from.IsZero() && h.ClosedAt.Before(from) {
				continue
			}
			if !to.IsZero() && h.ClosedAt.After(to) {
				continue
			}
			rows = append(rows, row{
				Ref: h.Ref, DeviceID: h.DeviceID, RuleID: h.RuleID, RemotePort: h.RemotePort,
				PeerIP: maskIPString(h.PeerIP), PeerPort: h.PeerPort,
				AcceptedAt: fmtTime(h.AcceptedAt), ReadyAt: fmtTime(h.ReadyAt), ClosedAt: fmtTime(h.ClosedAt),
				State: h.StateAtClose, Code: h.Code, BytesUp: h.BytesUp, BytesDown: h.BytesDown, DurationMs: h.DurationMs,
			})
		}
	}
	if format == "json" {
		b, err := json.MarshalIndent(map[string]any{"kind": "connections", "generatedAt": s.now().UTC().Format(time.RFC3339), "from": fmtTime(from), "to": fmtTime(to), "count": len(rows), "items": rows, "note": "来源 IP 已脱敏"}, "", "  ")
		return "yeebox-connections-" + iso + ".json", "application/json", append(b, '\n'), err
	}
	table := [][]string{{"ref", "deviceId", "ruleId", "remotePort", "peerIp", "peerPort", "acceptedAt", "readyAt", "closedAt", "stateAtClose", "code", "bytesUp", "bytesDown", "durationMs"}}
	for _, r := range rows {
		table = append(table, []string{r.Ref, r.DeviceID, r.RuleID, fmt.Sprint(r.RemotePort), r.PeerIP, fmt.Sprint(r.PeerPort), r.AcceptedAt, r.ReadyAt, r.ClosedAt, r.State, r.Code, fmt.Sprint(r.BytesUp), fmt.Sprint(r.BytesDown), fmt.Sprint(r.DurationMs)})
	}
	b, err := writeCSV(table)
	return "yeebox-connections-" + iso + ".csv", "text/csv; charset=utf-8", b, err
}

func (s *Server) buildEventExport(acc Account, format string, from, to time.Time, iso string) (string, string, []byte, error) {
	p := s.store.Current()
	now := s.now()
	type ev struct {
		At       string `json:"at"`
		Kind     string `json:"kind"`
		DeviceID string `json:"deviceId"`
		RuleID   string `json:"ruleId,omitempty"`
		Port     int    `json:"port,omitempty"`
		Code     string `json:"code,omitempty"`
		Message  string `json:"message"`
		PeerIP   string `json:"peerIp,omitempty"`
	}
	events := []ev{}
	if s.app != nil {
		for i := range p.Devices {
			d := &p.Devices[i]
			if !inGroupScope(acc, d.GroupID) {
				continue
			}
			for _, h := range s.app.DeviceHistory(d.ID) {
				if (!from.IsZero() && h.At.Before(from)) || (!to.IsZero() && h.At.After(to)) {
					continue
				}
				events = append(events, ev{At: fmtTime(h.At), Kind: h.Kind, DeviceID: d.ID, Code: h.Code, Message: eventMessage(h.Kind, h.Code), PeerIP: maskIPString(h.PeerIP)})
			}
		}
		for _, h := range s.history(acc, p, from, to, "") {
			d := p.DeviceByID(h.DeviceID)
			if d == nil || !inGroupScope(acc, d.GroupID) {
				continue
			}
			if (!from.IsZero() && h.ClosedAt.Before(from)) || (!to.IsZero() && h.ClosedAt.After(to)) {
				continue
			}
			events = append(events, ev{At: fmtTime(h.ClosedAt), Kind: "connection_closed", DeviceID: h.DeviceID, RuleID: h.RuleID, Port: h.RemotePort, Code: h.Code, Message: fmt.Sprintf("连接关闭 %s（%d ms）", h.Code, h.DurationMs), PeerIP: maskIPString(h.PeerIP)})
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].At > events[j].At })
	_ = now
	if format == "json" {
		b, err := json.MarshalIndent(map[string]any{"kind": "events", "generatedAt": s.now().UTC().Format(time.RFC3339), "count": len(events), "items": events}, "", "  ")
		return "yeebox-events-" + iso + ".json", "application/json", append(b, '\n'), err
	}
	table := [][]string{{"at", "kind", "deviceId", "ruleId", "port", "code", "message", "peerIp"}}
	for _, e := range events {
		table = append(table, []string{e.At, e.Kind, e.DeviceID, e.RuleID, fmt.Sprint(e.Port), e.Code, e.Message, e.PeerIP})
	}
	b, err := writeCSV(table)
	return "yeebox-events-" + iso + ".csv", "text/csv; charset=utf-8", b, err
}

func (s *Server) handleExportsCreate(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !s.writesGuard(w, r) {
		return
	}
	if !canExport(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "role cannot export reports", "", "")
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
	if err := hasOnlyKeys(m, "kind", "format", "from", "to"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	var kind, format, fromStr, toStr string
	if err := decodeField(m, "kind", &kind, true); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "kind", "")
		return
	}
	if _, ok := m["format"]; ok {
		_ = decodeField(m, "format", &format, true)
	}
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "format must be json or csv", "format", "")
		return
	}
	var from, to time.Time
	if rawFrom, ok := m["from"]; ok {
		_ = decodeStrictJSON(rawFrom, &fromStr)
		var perr error
		from, perr = policy.ParseTime(fromStr)
		if perr != nil {
			s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "from must be RFC3339", "from", "")
			return
		}
	}
	if rawTo, ok := m["to"]; ok {
		_ = decodeStrictJSON(rawTo, &toStr)
		var perr error
		to, perr = policy.ParseTime(toStr)
		if perr != nil {
			s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "to must be RFC3339", "to", "")
			return
		}
	}
	if !from.IsZero() && !to.IsZero() && !to.After(from) {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "to must be after from", "to", "")
		return
	}
	now := s.now().UTC()
	filename, contentType, data, berr := s.buildExport(ac.Account, kind, format, from, to)
	if berr != nil {
		status := http.StatusUnprocessableEntity
		code := "VALIDATION_FAILED"
		if strings.Contains(berr.Error(), "administrator") || strings.Contains(berr.Error(), "role cannot") {
			status, code = http.StatusForbidden, "FORBIDDEN"
		}
		s.writeError(w, r, status, code, berr.Error(), "", "")
		return
	}
	if len(data) > 8<<20 {
		s.writeError(w, r, http.StatusUnprocessableEntity, "EXPORT_TOO_LARGE", "export exceeds size limit; narrow the time range", "", "")
		return
	}
	id := "exp_" + policy.NewID("", 8)
	path := filepath.Join(s.cfg.StateDir, "exports", id+"."+format)
	if err := atomicWriteFile(path, data, 0o600); err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to write export file", "", "")
		return
	}
	rec := &ExportRecord{
		ID: id, Kind: kind, Format: format, Filename: filename, OwnerID: ac.Account.ID,
		OwnerName: ac.Account.Username, Path: path, Size: int64(len(data)), Status: "ready",
		CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute), From: fmtTime(from), To: fmtTime(to),
	}
	if err := s.auditAppend(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "export.create",
		Target: kind + ":" + id, Reason: "create " + kind + " export", Result: "success", RequestID: requestIDFrom(r),
	}); err != nil {
		_ = os.Remove(path)
		s.writeError(w, r, http.StatusServiceUnavailable, "AUDIT_DEGRADED", "audit persistence failed; export refused", "", "")
		return
	}
	s.mu.Lock()
	s.cleanupMapsLocked(now)
	s.exports[id] = rec
	s.mu.Unlock()
	_ = contentType
	s.writeJSON(w, r, http.StatusCreated, map[string]any{
		"export": map[string]any{
			"id": rec.ID, "kind": rec.Kind, "format": rec.Format, "filename": rec.Filename,
			"size": rec.Size, "status": rec.Status, "createdAt": rec.CreatedAt,
			"expiresAt": rec.ExpiresAt, "downloadUrl": "/boss/api/v1/exports/" + rec.ID + "/download",
		},
	})
}

func (s *Server) handleExports(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	now := s.now()
	s.mu.Lock()
	s.cleanupMapsLocked(now)
	items := []map[string]any{}
	ids := make([]string, 0, len(s.exports))
	for id := range s.exports {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return s.exports[ids[i]].CreatedAt.After(s.exports[ids[j]].CreatedAt) })
	for _, id := range ids {
		ex := s.exports[id]
		if ex.OwnerID != ac.Account.ID {
			continue
		}
		items = append(items, map[string]any{
			"id": ex.ID, "kind": ex.Kind, "format": ex.Format, "filename": ex.Filename,
			"size": ex.Size, "status": ex.Status, "createdAt": ex.CreatedAt, "expiresAt": ex.ExpiresAt,
			"downloadUrl": "/boss/api/v1/exports/" + ex.ID + "/download",
		})
	}
	s.mu.Unlock()
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleExportDownload(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	id := r.PathValue("id")
	now := s.now()
	s.mu.Lock()
	s.cleanupMapsLocked(now)
	ex := s.exports[id]
	s.mu.Unlock()
	fail := func(status int, code, msg string) {
		_, _ = s.audit.Append(audit.Entry{
			Actor: ac.Account.Username, Role: ac.Account.Role, Action: "export.download",
			Target: id, Result: "failure", Error: code, RequestID: requestIDFrom(r),
		})
		s.writeError(w, r, status, code, msg, "", "")
	}
	if ex == nil {
		fail(http.StatusNotFound, "NOT_FOUND", "export not found or expired")
		return
	}
	if ex.OwnerID != ac.Account.ID {
		fail(http.StatusNotFound, "NOT_FOUND", "export not found or expired")
		return
	}
	if !now.Before(ex.ExpiresAt) {
		s.mu.Lock()
		delete(s.exports, id)
		s.mu.Unlock()
		_ = os.Remove(ex.Path)
		fail(http.StatusGone, "EXPORT_EXPIRED", "export file has expired")
		return
	}
	if !canExport(ac.Account) || (ex.Kind == "audit" && !canViewAudit(ac.Account)) || (ex.Kind == "policy" && !isSystemAdmin(ac.Account)) {
		fail(http.StatusForbidden, "FORBIDDEN", "current permissions no longer allow this download")
		return
	}
	data, err := os.ReadFile(ex.Path)
	if err != nil {
		fail(http.StatusGone, "EXPORT_MISSING", "export file is no longer available")
		return
	}
	if _, err := s.audit.Append(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "export.download",
		Target: ex.Kind + ":" + ex.ID, Result: "success", RequestID: requestIDFrom(r),
	}); err != nil {
		s.telemetry.RaiseSecurityEvent("audit", "导出下载审计写入失败", now)
	}
	contentType := "application/json"
	if ex.Format == "csv" {
		contentType = "text/csv; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(ex.Filename, `"`, "")+`"`)
	w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleImportsValidate(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canManageDevices(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "device management permission required", "", "")
		return
	}
	raw, err := readLimited(r.Body, MaxImportBytes)
	if err != nil {
		s.writeError(w, r, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "import exceeds 1 MiB", "", "")
		return
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "empty import", "", "")
		return
	}
	// Accept either a bare policy document or {kind, policy} export wrapper.
	p, perr := policy.ParsePolicy(raw, MaxImportBytes)
	if perr != nil {
		var wrapper struct {
			Kind   string          `json:"kind"`
			Policy json.RawMessage `json:"policy"`
		}
		if err := json.Unmarshal(raw, &wrapper); err == nil && len(wrapper.Policy) > 0 {
			p, perr = policy.ParsePolicy(wrapper.Policy, MaxImportBytes)
		}
	}
	if perr != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid policy import: "+perr.Error(), "", "")
		return
	}
	if p.Version < 1 {
		p.Version = 1
	}
	warnings := []string{"缺少身份凭据的设备将作为待登记草稿，不能直接启用；导入不包含或恢复凭据材料"}
	drafts := 0
	for i := range p.Devices {
		if len(p.Devices[i].TokenSlots) == 0 {
			drafts++
		}
		// Never accept credential digests through web import.
		p.Devices[i].TokenSlots = []policy.TokenSlot{}
		p.Devices[i].Enabled = false
		p.Devices[i].RegisteredOnly = true
		drafts = func() int {
			return drafts
		}()
	}
	// validate structure against host (zero slots compile as unregistered sentinel)
	if err := p.Validate(s.store.Host()); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "IMPORT_INVALID", err.Error(), "", "")
		return
	}
	if s.store.Revoked().RetiredDevices != nil {
		warnings = append(warnings, "导入的设备如与已退役内部身份冲突将被拒绝；吊销记录独立保护")
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"valid": true,
		"summary": map[string]any{
			"devices": len(p.Devices), "drafts": draftCount(p), "entries": len(p.Entries),
			"groups": len(p.Groups), "portPools": len(p.PortPools), "templates": len(p.Templates),
			"accessSets": len(p.AccessSets), "alertRules": len(p.AlertRules),
		},
		"warnings": warnings,
		"note":     "校验通过不代表已应用；应用前需要重新预览通过统一变更流程",
	})
}

func draftCount(p *policy.Policy) int {
	n := 0
	for i := range p.Devices {
		if len(p.Devices[i].TokenSlots) == 0 {
			n++
		}
	}
	return n
}

// keep imports referenced for future extensions
var _ = device.HistoryEvent{}
