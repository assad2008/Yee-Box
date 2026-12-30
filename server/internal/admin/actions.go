package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"yeebox/server/internal/audit"
	"yeebox/server/internal/policy"
)

type actionPreview struct {
	ID               string
	UserID           string
	Username         string
	Action           string
	Reason           string
	Targets          []string
	CurrentSessionID string
	Assignee         string
	Until            time.Time
	Which            string
	Label            string
	RequiresReauth   bool
	ConfirmType      string
	ConfirmHint      string
	Impact           map[string]any
	ExpiresAt        time.Time
	CreatedAt        time.Time
}

func actionRequiresReauth(action string) bool {
	switch action {
	case "control.disconnect", "certificate.reload":
		return true
	}
	return false
}

var validActions = map[string]bool{
	"session.disconnect": true, "queue.cancel": true, "control.disconnect": true,
	"alert.ack": true, "alert.assign": true, "alert.silence": true,
	"admin_session.revoke": true, "certificate.reload": true, "backup.create": true,
	"notification.test": true,
}

func parseActionRequest(raw []byte) (*actionPreview, error) {
	m, err := decodeStrictObject(raw)
	if err != nil {
		return nil, err
	}
	if err := hasOnlyKeys(m, "action", "reason", "targets", "assignee", "until", "which", "label"); err != nil {
		return nil, err
	}
	var action, reason string
	if err := decodeField(m, "action", &action, true); err != nil {
		return nil, err
	}
	if !validActions[action] {
		return nil, fmt.Errorf("unsupported action %q", action)
	}
	if err := decodeField(m, "reason", &reason, true); err != nil {
		return nil, err
	}
	if strings.TrimSpace(reason) == "" {
		return nil, fmt.Errorf("reason: a non-empty reason is required")
	}
	ap := &actionPreview{Action: action, Reason: reason}
	if _, ok := m["targets"]; ok {
		if err := decodeField(m, "targets", &ap.Targets, true); err != nil {
			return nil, err
		}
	}
	if len(ap.Targets) > 200 {
		return nil, fmt.Errorf("targets: at most 200 targets per action")
	}
	if _, ok := m["assignee"]; ok {
		_ = decodeField(m, "assignee", &ap.Assignee, false)
	}
	if _, ok := m["which"]; ok {
		_ = decodeField(m, "which", &ap.Which, false)
	}
	if _, ok := m["label"]; ok {
		_ = decodeField(m, "label", &ap.Label, false)
	}
	if _, ok := m["until"]; ok {
		var untilStr string
		if err := decodeField(m, "until", &untilStr, true); err != nil {
			return nil, err
		}
		t, err := policy.ParseTime(untilStr)
		if err != nil {
			return nil, fmt.Errorf("until: %v", err)
		}
		ap.Until = t
	}
	return ap, nil
}

func (s *Server) authorizeAction(acc Account, ap *actionPreview) *apiError {
	deny := func(msg string) *apiError { return &apiError{Status: 403, Code: "FORBIDDEN", Message: msg} }
	switch ap.Action {
	case "session.disconnect", "queue.cancel", "control.disconnect":
		if !canOperate(acc) {
			return deny("role cannot disconnect sessions or controls")
		}
	case "alert.ack", "alert.assign", "alert.silence":
		if !canManageAlerts(acc) {
			return deny("role cannot manage alerts")
		}
	case "admin_session.revoke":
		if !canOperate(acc) && !canRead(acc) {
			return deny("not permitted")
		}
	case "certificate.reload", "backup.create":
		if !canManageNode(acc) {
			return deny("system administrator required")
		}
	case "notification.test":
		if !canManageAlerts(acc) {
			return deny("role cannot test notifications")
		}
	default:
		return &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "unsupported action"}
	}
	if len(ap.Targets) == 0 && ap.Action != "certificate.reload" && ap.Action != "backup.create" {
		return &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "targets are required"}
	}
	if len(ap.Targets) == 0 && ap.Action == "certificate.reload" && ap.Which == "" {
		return &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "which (access or admin) is required"}
	}
	// Scope and existence checks.
	p := s.store.Current()
	switch ap.Action {
	case "session.disconnect", "queue.cancel":
		for _, ref := range ap.Targets {
			info, ok := s.appLiveSession(ref)
			if !ok {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: fmt.Sprintf("connection %q not found", ref)}
			}
			d := p.DeviceByID(info.DeviceID)
			if d == nil || !inGroupScope(acc, d.GroupID) {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: fmt.Sprintf("connection %q not found", ref)}
			}
			if ap.Action == "queue.cancel" && info.State != "queued" {
				return &apiError{Status: 409, Code: "STATE_CONFLICT", Message: fmt.Sprintf("connection %q is not queued", ref)}
			}
			if ap.Action == "session.disconnect" && info.State == "queued" {
				return &apiError{Status: 409, Code: "STATE_CONFLICT", Message: fmt.Sprintf("connection %q is queued; use queue.cancel", ref)}
			}
		}
	case "control.disconnect":
		for _, dev := range ap.Targets {
			if !isSystemAdmin(acc) {
				if _, ok := deviceVisible(acc, p, dev); !ok {
					return &apiError{Status: 404, Code: "NOT_FOUND", Message: "device not found"}
				}
			}
			if p.DeviceByID(dev) == nil {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "device not found"}
			}
		}
		if len(ap.Targets) == 1 {
			ap.ConfirmType, ap.ConfirmHint = "objectName", ap.Targets[0]
		} else {
			ap.ConfirmType, ap.ConfirmHint = "count", strconv.Itoa(len(ap.Targets))
		}
	case "alert.ack", "alert.assign", "alert.silence":
		for _, id := range ap.Targets {
			a, ok := s.telemetry.AlertByID(id)
			if !ok {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "alert not found"}
			}
			if a.Status == "resolved" {
				return &apiError{Status: 409, Code: "ALERT_RESOLVED", Message: "alert is already resolved"}
			}
		}
		if ap.Action == "alert.assign" && strings.TrimSpace(ap.Assignee) == "" {
			return &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "assignee is required"}
		}
		if ap.Action == "alert.silence" {
			if !ap.Until.After(s.now()) {
				return &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "until must be in the future", Field: "until"}
			}
			if strings.TrimSpace(ap.Reason) == "" {
				return &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "silence reason is required", Field: "reason"}
			}
		}
	case "admin_session.revoke":
		for _, id := range ap.Targets {
			sess, ok := s.sessions.GetByID(id)
			if !ok {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "session not found"}
			}
			if !isSystemAdmin(acc) && sess.AccountID != acc.ID {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "session not found"}
			}
			if id == ap.CurrentSessionID {
				return &apiError{Status: 409, Code: "STATE_CONFLICT", Message: "cannot revoke the current session"}
			}
		}
	case "certificate.reload":
		if ap.Which != "access" && ap.Which != "admin" {
			return &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "which must be access or admin", Field: "which"}
		}
	case "backup.create":
		if len(ap.Label) > 32 {
			return &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "label too long", Field: "label"}
		}
	case "notification.test":
		if len(ap.Targets) != 1 {
			return &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "exactly one channel target is required"}
		}
		found := false
		for _, ch := range s.telemetry.Channels() {
			if ch.ID == ap.Targets[0] {
				found = true
				break
			}
		}
		if !found {
			return &apiError{Status: 404, Code: "NOT_FOUND", Message: "notification channel not found"}
		}
	}
	return nil
}

func (s *Server) appLiveSession(ref string) (sessionLive, bool) {
	if s.app == nil {
		return sessionLive{}, false
	}
	si, ok := s.app.LiveSession(ref)
	if !ok {
		return sessionLive{}, false
	}
	return sessionLive{Ref: si.Ref, ID: si.ID, Kind: si.Kind, State: si.State, DeviceID: si.DeviceID, RuleID: si.RuleID, RemotePort: si.RemotePort, PeerIP: si.PeerIP, PeerPort: si.PeerPort, AcceptedAt: si.AcceptedAt.UTC().Format(time.RFC3339), BytesUp: si.BytesUp, BytesDown: si.BytesDown}, true
}

type sessionLive struct {
	Ref        string `json:"ref"`
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	State      string `json:"state"`
	DeviceID   string `json:"deviceId"`
	RuleID     string `json:"ruleId"`
	RemotePort int    `json:"remotePort"`
	PeerIP     string `json:"peerIp"`
	PeerPort   int    `json:"peerPort"`
	AcceptedAt string `json:"acceptedAt"`
	BytesUp    int64  `json:"bytesUp"`
	BytesDown  int64  `json:"bytesDown"`
}

func (s *Server) actionImpact(ap *actionPreview) map[string]any {
	items := []map[string]any{}
	impact := map[string]any{"targetCount": len(ap.Targets), "items": items}
	switch ap.Action {
	case "session.disconnect", "queue.cancel":
		for _, ref := range ap.Targets {
			if si, ok := s.appLiveSession(ref); ok {
				items = append(items, map[string]any{"ref": si.Ref, "state": si.State, "deviceId": si.DeviceID, "ruleId": si.RuleID, "port": si.RemotePort, "willClose": true})
			}
		}
	case "control.disconnect":
		online := map[string]string{}
		if s.app != nil {
			for _, c := range s.app.ControlSnapshots() {
				if c.Active {
					online[c.DeviceID] = c.ControlID
				}
			}
		}
		for _, dev := range ap.Targets {
			_, isOn := online[dev]
			items = append(items, map[string]any{"deviceId": dev, "online": isOn, "willDisconnect": isOn})
		}
		impact["controlsToClose"] = len(online)
	case "alert.ack", "alert.assign", "alert.silence":
		for _, id := range ap.Targets {
			if a, ok := s.telemetry.AlertByID(id); ok {
				items = append(items, map[string]any{"alertId": id, "name": a.Name, "severity": a.Severity, "status": a.Status})
			}
		}
	case "admin_session.revoke":
		for _, id := range ap.Targets {
			if sess, ok := s.sessions.GetByID(id); ok {
				items = append(items, map[string]any{"sessionId": id, "username": sess.Username, "willRevoke": true})
			}
		}
	case "certificate.reload":
		impact["which"] = ap.Which
	case "backup.create":
		impact["label"] = ap.Label
	case "notification.test":
		for _, id := range ap.Targets {
			for _, ch := range s.telemetry.Channels() {
				if ch.ID == id {
					items = append(items, map[string]any{"channel": ch.ID, "name": ch.Name, "test": true})
				}
			}
		}
	}
	return impact
}

func (s *Server) handleActionsPreview(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	ap, err := parseActionRequest(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	ap.UserID = ac.Account.ID
	ap.Username = ac.Account.Username
	ap.CurrentSessionID = ac.Session.ID
	if aerr := s.authorizeAction(ac.Account, ap); aerr != nil {
		s.writeAPIError(w, r, aerr)
		return
	}
	now := s.now()
	id := "ap_" + policy.NewID("", 8)
	ap.ID = id
	ap.ExpiresAt = now.Add(60 * time.Second)
	ap.CreatedAt = now
	ap.RequiresReauth = actionRequiresReauth(ap.Action)
	imp := s.actionImpact(ap)
	ap.Impact = imp
	s.mu.Lock()
	s.cleanupMapsLocked(now)
	s.actionPrevs[id] = ap
	s.mu.Unlock()
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"previewId": id, "action": ap.Action, "expiresInSec": 60,
		"expiresAt":      ap.ExpiresAt.UTC().Format(time.RFC3339),
		"requiresReauth": ap.RequiresReauth, "confirmType": ap.ConfirmType, "confirmHint": ap.ConfirmHint,
		"impact": imp, "targets": ap.Targets,
	})
}

func (s *Server) handleActionsExecute(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !s.writesGuard(w, r) {
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey == "" || len(idemKey) > 128 {
		s.writeError(w, r, http.StatusUnprocessableEntity, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key header is required", "", "")
		return
	}
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid request body", "", err.Error())
		return
	}
	if err := hasOnlyKeys(m, "previewId", "confirm"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	previewID, err := decodeStringField(m, "previewId", true)
	if err != nil || previewID == "" {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "previewId is required", "previewId", "")
		return
	}
	confirm, _ := decodeStringField(m, "confirm", false)
	now := s.now()
	contentHash := hashHex(ac.Account.ID + "|action|" + previewID + "|" + confirm)
	if replay, conflict := s.idempotencyCheck(idemKey, ac.Account.ID, contentHash, now); replay != nil {
		s.writeIdempotentReplay(w, r, replay)
		return
	} else if conflict {
		s.writeError(w, r, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "Idempotency-Key was already used with a different request", "", "")
		return
	}
	s.mu.Lock()
	ap := s.actionPrevs[previewID]
	if ap != nil && !now.Before(ap.ExpiresAt) {
		delete(s.actionPrevs, previewID)
		ap = nil
	}
	s.mu.Unlock()
	if ap == nil || ap.UserID != ac.Account.ID {
		s.writeError(w, r, http.StatusConflict, "PREVIEW_EXPIRED", "action preview not found or expired", "", "preview the action again")
		return
	}
	if ap.ConfirmType != "" && confirm != ap.ConfirmHint {
		s.writeError(w, r, http.StatusUnprocessableEntity, "CONFIRMATION_REQUIRED", "additional confirmation is required", "confirm", ap.ConfirmHint)
		return
	}
	if aerr := s.authorizeAction(ac.Account, ap); aerr != nil {
		s.writeAPIError(w, r, aerr)
		return
	}
	if ap.RequiresReauth && !s.sessions.ReauthValid(ac.Session) {
		s.writeError(w, r, http.StatusForbidden, "REAUTH_REQUIRED", "this action requires recent re-authentication", "", "verify your password again within 5 minutes")
		return
	}
	status, body := s.executeAction(ac.Account, ap, requestIDFrom(r))
	s.mu.Lock()
	delete(s.actionPrevs, previewID)
	s.mu.Unlock()
	if status == http.StatusAccepted {
		s.idempotencyStore(idemKey, ac.Account.ID, contentHash, status, body, now)
	}
	s.writeJSON(w, r, status, body)
}

func (s *Server) executeAction(actor Account, ap *actionPreview, reqID string) (int, map[string]any) {
	now := s.now()
	s.mu.Lock()
	op := s.newOperationLocked("action", ap.Action, ap.Action, actor.Username, ap.Reason, ap.Targets)
	s.mu.Unlock()
	op.RequestID = reqID
	if err := s.auditAppend(audit.Entry{
		Actor: actor.Username, Role: actor.Role, Action: "action." + ap.Action, Result: "intent",
		OperationID: op.ID, Target: ap.Action, ObjectIDs: ap.Targets, Reason: ap.Reason,
		TargetCount: len(ap.Targets), RequestID: reqID,
	}); err != nil {
		s.mu.Lock()
		s.finishOperation(op, "failed", "audit intent could not be persisted", "", nil)
		s.mu.Unlock()
		return http.StatusServiceUnavailable, map[string]any{"code": "AUDIT_DEGRADED", "message": "audit persistence failed"}
	}
	items := []OperationItem{}
	secrets := map[string]any{}
	var actionErr string
	succeed := func(target, msg string) {
		items = append(items, OperationItem{Target: target, Status: "succeeded", Message: msg})
	}
	partial := func(target, status, code, msg string) {
		items = append(items, OperationItem{Target: target, Status: status, Code: code, Message: msg})
	}
	switch ap.Action {
	case "session.disconnect", "queue.cancel":
		if s.app == nil {
			actionErr = "relay app unavailable"
			break
		}
		for _, ref := range ap.Targets {
			info, ok := s.app.LiveSession(ref)
			if !ok {
				partial(ref, "already_ended", "NOT_FOUND", "connection already ended")
				continue
			}
			if ap.Action == "queue.cancel" && info.State != "queued" {
				partial(ref, "failed", "STATE_CONFLICT", "connection is no longer queued")
				continue
			}
			if ap.Action == "session.disconnect" && info.State == "queued" {
				partial(ref, "failed", "STATE_CONFLICT", "connection is queued; use queue.cancel")
				continue
			}
			code := "ADMIN_DISCONNECT"
			if ap.Action == "queue.cancel" {
				code = "ADMIN_CANCEL"
			}
			res, _ := s.app.DisconnectConnection(ref, code)
			switch res {
			case "closed":
				if ap.Action == "queue.cancel" {
					succeed(ref, "canceled")
				} else {
					succeed(ref, "closed")
				}
			case "already_closed":
				partial(ref, "already_ended", "ALREADY_CLOSED", "connection already closed")
			default:
				partial(ref, "already_ended", "NOT_FOUND", "connection already ended")
			}
		}
	case "control.disconnect":
		if s.app == nil {
			actionErr = "relay app unavailable"
			break
		}
		for _, dev := range ap.Targets {
			if s.app.DisconnectControl(dev, "ADMIN_DISCONNECT") {
				succeed(dev, "control connection closed; authorization preserved")
			} else {
				partial(dev, "already_ended", "NOT_ONLINE", "no active control connection")
			}
		}
	case "alert.ack":
		for _, id := range ap.Targets {
			if _, err := s.telemetry.Ack(id, actor.Username, now); err != nil {
				if strings.Contains(err.Error(), "resolved") {
					partial(id, "already_ended", "ALERT_RESOLVED", err.Error())
				} else {
					partial(id, "failed", "ERROR", err.Error())
				}
			} else {
				succeed(id, "acknowledged")
			}
		}
	case "alert.assign":
		for _, id := range ap.Targets {
			if _, err := s.telemetry.Assign(id, ap.Assignee, now); err != nil {
				partial(id, "failed", "ERROR", err.Error())
			} else {
				succeed(id, "assigned to "+ap.Assignee)
			}
		}
	case "alert.silence":
		for _, id := range ap.Targets {
			if _, err := s.telemetry.Silence(id, ap.Reason, ap.Until, now); err != nil {
				if strings.Contains(err.Error(), "resolved") {
					partial(id, "already_ended", "ALERT_RESOLVED", err.Error())
				} else {
					partial(id, "failed", "ERROR", err.Error())
				}
			} else {
				succeed(id, "silenced until "+ap.Until.UTC().Format(time.RFC3339))
			}
		}
	case "admin_session.revoke":
		for _, id := range ap.Targets {
			if id == "" {
				partial(id, "failed", "INVALID_TARGET", "empty session id")
				continue
			}
			if s.sessions.RevokeByID(id) {
				succeed(id, "revoked")
			} else {
				partial(id, "already_ended", "NOT_FOUND", "session already ended")
			}
		}
	case "certificate.reload":
		if ap.Which == "admin" {
			leaf, err := s.cfg.ReloadCertificate()
			if err != nil {
				actionErr = "admin certificate reload failed: " + err.Error()
				partial("admin", "failed", "CERT_RELOAD_FAILED", err.Error())
				s.telemetry.RaiseSecurityEvent("certificate", "管理证书重载失败："+err.Error(), now)
			} else {
				succeed("admin", "reloaded certificate "+leaf.SerialNumber.String()+" valid until "+leaf.NotAfter.UTC().Format(time.RFC3339))
			}
		} else {
			if s.reloadAccessCert == nil {
				actionErr = "access certificate reload is not configured"
				partial("access", "failed", "CERT_RELOAD_FAILED", actionErr)
			} else if err := s.reloadAccessCert(); err != nil {
				actionErr = "access certificate reload failed: " + err.Error()
				partial("access", "failed", "CERT_RELOAD_FAILED", err.Error())
				s.telemetry.RaiseSecurityEvent("certificate", "接入证书重载失败："+err.Error(), now)
			} else {
				succeed("access", "access certificate reloaded for new handshakes")
			}
		}
	case "backup.create":
		label := ap.Label
		if label == "" {
			label = "manual"
		}
		info, err := s.store.CreateBackup(label, now)
		if err != nil {
			actionErr = "backup failed: " + err.Error()
			partial(label, "failed", "BACKUP_FAILED", err.Error())
		} else {
			succeed(info.ID, "created backup")
			secrets["backup"] = info
		}
	case "notification.test":
		for _, ch := range ap.Targets {
			d, err := s.telemetry.TestChannel(ch)
			if err != nil {
				actionErr = "notification test failed: " + err.Error()
				partial(ch, "failed", "NOTIFY_FAILED", err.Error())
			} else {
				succeed(ch, "test delivery "+d.ID+" queued")
			}
		}
	default:
		actionErr = "unsupported action"
	}
	// Determine overall status.
	succ, failed, ended := 0, 0, 0
	for _, it := range items {
		switch it.Status {
		case "succeeded":
			succ++
		case "already_ended":
			ended++
		default:
			failed++
		}
	}
	final := "succeeded"
	if failed > 0 && succ == 0 {
		final = "failed"
	} else if failed > 0 || ended > 0 {
		final = "partial_success"
	}
	if actionErr == "" && len(items) == 0 {
		final = "failed"
		actionErr = "no targets processed"
	}
	now2 := s.now().UTC()
	s.mu.Lock()
	s.finishOperation(op, final, actionErr, "", items)
	s.mu.Unlock()
	_, _ = s.audit.Append(audit.Entry{
		Actor: actor.Username, Role: actor.Role, Action: "action." + ap.Action, Result: final,
		OperationID: op.ID, Target: ap.Action, ObjectIDs: ap.Targets, Reason: ap.Reason,
		TargetCount: len(ap.Targets), Error: actionErr, RequestID: reqID,
	})
	body := map[string]any{
		"operationId": op.ID, "taskId": op.ID, "action": ap.Action, "status": final,
		"items": items, "error": actionErr, "finishedAt": now2.Format(time.RFC3339),
	}
	if len(secrets) > 0 {
		body["secrets"] = secrets
	}
	return http.StatusAccepted, body
}
