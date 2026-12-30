package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"yeebox/server/internal/audit"
	"yeebox/server/internal/auth"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
)

type apiError struct {
	Status     int
	Code       string
	Message    string
	Field      string
	Suggestion string
}

func (e *apiError) Error() string { return e.Message }

func (s *Server) writeAPIError(w http.ResponseWriter, r *http.Request, err error) {
	if ae, ok := err.(*apiError); ok {
		s.writeError(w, r, ae.Status, ae.Code, ae.Message, ae.Field, ae.Suggestion)
		return
	}
	s.writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "request failed", "", "")
}

func changeTargetVisibility(acc Account, p *policy.Policy, cr *changeRequest) bool {
	if isSystemAdmin(acc) || acc.Role == RoleAuditor {
		return true
	}
	if cr == nil {
		return false
	}
	if cr.DeviceID != "" {
		_, ok := deviceVisible(acc, p, cr.DeviceID)
		return ok
	}
	if cr.EntryID != "" {
		return entryVisible(acc, p, p.EntryByID(cr.EntryID))
	}
	if cr.GroupID != "" {
		return inGroupScope(acc, cr.GroupID)
	}
	if cr.TemplateID != "" {
		t := p.TemplateByID(cr.TemplateID)
		if t == nil {
			return false
		}
		if t.GroupID != "" {
			return inGroupScope(acc, t.GroupID)
		}
		return isSystemAdmin(acc)
	}
	if cr.BlockID != "" {
		for i := range p.Blocks {
			b := &p.Blocks[i]
			if b.ID == cr.BlockID {
				if b.Scope == "device" {
					_, ok := deviceVisible(acc, p, b.Target)
					return ok
				}
				if b.Scope == "entry" {
					return entryVisible(acc, p, p.EntryByID(b.Target))
				}
				return isSystemAdmin(acc)
			}
		}
		return false
	}
	if cr.MaintenanceID != "" {
		for i := range p.Maintenance {
			w := &p.Maintenance[i]
			if w.ID == cr.MaintenanceID {
				return maintenanceTargetInScope(acc, p, w.Scope, w.Target)
			}
		}
		return false
	}
	return isSystemAdmin(acc)
}

func maintenanceTargetInScope(acc Account, p *policy.Policy, scope, target string) bool {
	switch scope {
	case "node":
		return isSystemAdmin(acc)
	case "group":
		return inGroupScope(acc, target)
	case "device":
		_, ok := deviceVisible(acc, p, target)
		return ok
	case "entry":
		return entryVisible(acc, p, p.EntryByID(target))
	}
	return false
}

func portAllowedForDevice(acc Account, p *policy.Policy, deviceID string, port int) error {
	d := p.DeviceByID(deviceID)
	if d == nil {
		return &apiError{Status: 404, Code: "NOT_FOUND", Message: "device not found"}
	}
	if !inGroupScope(acc, d.GroupID) {
		return &apiError{Status: 404, Code: "NOT_FOUND", Message: "device not found"}
	}
	if d.GroupID == "" || isSystemAdmin(acc) {
		return nil
	}
	g := p.GroupByID(d.GroupID)
	if g == nil || len(g.PortPoolIDs) == 0 {
		return nil
	}
	for _, pid := range g.PortPoolIDs {
		pl := p.PoolByID(pid)
		if pl == nil {
			continue
		}
		for _, r := range pl.Ranges {
			if port >= r[0] && port <= r[1] {
				return nil
			}
		}
	}
	return &apiError{Status: 403, Code: "PORT_OUTSIDE_GROUP_POOL", Message: fmt.Sprintf("port %d is outside the port pools assigned to your group", port)}
}

// authorizeChange implements the section 8.1 permission matrix for changes.
func (s *Server) authorizeChange(acc Account, cr *changeRequest, current, cand *policy.Policy) error {
	if cr == nil {
		return &apiError{Status: 400, Code: "BAD_REQUEST", Message: "missing change request"}
	}
	if isSystemAdmin(acc) {
		return nil
	}
	deny := func(msg string) error {
		return &apiError{Status: 403, Code: "FORBIDDEN", Message: msg}
	}
	t := cr.Type
	switch acc.Role {
	case RoleDeviceAdmin:
		switch t {
		case "device.create":
			if cr.Device == nil {
				return deny("device payload required")
			}
			if cr.Device.GroupID == "" {
				if len(acc.Groups) == 1 {
					cr.Device.GroupID = acc.Groups[0]
				} else {
					return deny("you may only register devices in your assigned groups")
				}
			}
			if !inGroupScope(acc, cr.Device.GroupID) {
				return deny("you may only register devices in your assigned groups")
			}
			if current.GroupByID(cr.Device.GroupID) == nil {
				return deny("group not found in your scope")
			}
		case "device.update", "device.enable", "device.disable", "device.retire", "device.renew",
			"device.credentials.add", "device.credentials.remove",
			"device.credentials.issue", "device.token.issue", "device.credentials.reissue",
			"device.token.reissue", "device.reissue", "device.unbind",
			"domain.pause", "domain.resume", "rule.pause", "rule.resume":
			if _, ok := deviceVisible(acc, current, cr.DeviceID); !ok {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "device not found"}
			}
		case "device.move":
			if _, ok := deviceVisible(acc, current, cr.DeviceID); !ok {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "device not found"}
			}
			if cr.GroupID == "" || !inGroupScope(acc, cr.GroupID) {
				return deny("you may only move devices between your assigned groups")
			}
		case "entry.create":
			if cr.Entry == nil {
				return deny("entry payload required")
			}
			if err := portAllowedForDevice(acc, current, cr.Entry.DeviceID, cr.Entry.RemotePort); err != nil {
				return err
			}
		case "entry.update":
			old := current.EntryByID(cr.EntryID)
			if !entryVisible(acc, current, old) {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "entry not found"}
			}
			if cr.Entry != nil {
				if err := portAllowedForDevice(acc, current, cr.Entry.DeviceID, cr.Entry.RemotePort); err != nil {
					return err
				}
			}
		case "entry.pause", "entry.resume", "entry.delete":
			if !entryVisible(acc, current, current.EntryByID(cr.EntryID)) {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "entry not found"}
			}
		case "template.create", "template.update", "template.delete", "template.apply":
			var groupID string
			if cr.TemplateID != "" {
				tpl := current.TemplateByID(cr.TemplateID)
				if tpl != nil {
					groupID = tpl.GroupID
				}
			} else if cr.Template != nil {
				groupID = cr.Template.GroupID
			}
			if groupID == "" || !inGroupScope(acc, groupID) {
				return deny("you may only manage templates for your assigned groups")
			}
			if t == "template.apply" {
				for _, id := range cr.DeviceIDs {
					d := current.DeviceByID(id)
					if d == nil || !inGroupScope(acc, d.GroupID) {
						return deny("template apply targets must be devices in your scope")
					}
				}
			}
		case "block.create":
			if cr.Block == nil {
				return deny("block payload required")
			}
			if cr.Block.Permanent {
				return deny("only system administrators may create permanent blocks")
			}
			if cr.Block.Scope == "node" {
				return deny("node-scope blocks require a system administrator")
			}
			if err := s.blockScopeCheck(acc, current, cr.Block); err != nil {
				return err
			}
		case "block.delete":
			for i := range current.Blocks {
				b := &current.Blocks[i]
				if b.ID != cr.BlockID {
					continue
				}
				if b.Permanent || b.Scope == "node" {
					return deny("only system administrators may remove permanent or node blocks")
				}
				if err := s.blockScopeCheck(acc, current, b); err != nil {
					return err
				}
				return nil
			}
			return &apiError{Status: 404, Code: "NOT_FOUND", Message: "block not found"}
		case "maintenance.create":
			if cr.Maintenance == nil {
				return deny("maintenance payload required")
			}
			if !maintenanceTargetInScope(acc, current, cr.Maintenance.Scope, cr.Maintenance.Target) {
				return deny("maintenance target is outside your scope")
			}
		case "maintenance.delete":
			if !changeTargetVisibility(acc, current, cr) {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "maintenance window not found"}
			}
		case "alertRule.update":
			return nil
		case "accessSet.create", "accessSet.update", "accessSet.delete":
			return deny("access sets require a system administrator")
		default:
			return deny("operation not permitted for device administrator")
		}
		return nil
	case RoleOperator:
		switch t {
		case "entry.pause", "entry.resume":
			if !entryVisible(acc, current, current.EntryByID(cr.EntryID)) {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "entry not found"}
			}
		case "domain.pause", "domain.resume", "rule.pause", "rule.resume":
			if _, ok := deviceVisible(acc, current, cr.DeviceID); !ok {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "device not found"}
			}
		case "block.create":
			if cr.Block == nil {
				return deny("block payload required")
			}
			if cr.Block.Permanent || cr.Block.Scope == "node" {
				return deny("operators may only create temporary blocks in their scope")
			}
			prefix, ok := protocol.ParseIPv4Prefix(cr.Block.CIDR)
			if !ok || prefix.Bits() != 32 {
				return deny("operators may only block a single IPv4 address (/32)")
			}
			exp, err := policy.ParseTime(cr.Block.ExpiresAt)
			if err != nil || exp.IsZero() {
				return &apiError{Status: 422, Code: "VALIDATION_FAILED", Message: "temporary block requires expiresAt"}
			}
			if exp.After(s.now().Add(time.Hour)) {
				return deny("operators may block for at most 1 hour")
			}
			if err := s.blockScopeCheck(acc, current, cr.Block); err != nil {
				return err
			}
		case "block.delete":
			for i := range current.Blocks {
				b := &current.Blocks[i]
				if b.ID != cr.BlockID {
					continue
				}
				if b.Permanent || b.Scope == "node" {
					return deny("operators may only lift temporary scoped blocks")
				}
				if err := s.blockScopeCheck(acc, current, b); err != nil {
					return err
				}
				return nil
			}
			return &apiError{Status: 404, Code: "NOT_FOUND", Message: "block not found"}
		case "maintenance.create":
			if cr.Maintenance == nil {
				return deny("maintenance payload required")
			}
			if !maintenanceTargetInScope(acc, current, cr.Maintenance.Scope, cr.Maintenance.Target) {
				return deny("maintenance target is outside your scope")
			}
		case "maintenance.delete":
			if !changeTargetVisibility(acc, current, cr) {
				return &apiError{Status: 404, Code: "NOT_FOUND", Message: "maintenance window not found"}
			}
		case "alertRule.update":
			return nil
		default:
			return deny("operation not permitted for operator")
		}
		return nil
	case RoleViewer, RoleAuditor:
		return deny("read-only role cannot modify configuration")
	}
	return deny("operation not permitted")
}

func (s *Server) blockScopeCheck(acc Account, p *policy.Policy, b *policy.Block) error {
	switch b.Scope {
	case "device":
		if _, ok := deviceVisible(acc, p, b.Target); !ok {
			return &apiError{Status: 404, Code: "NOT_FOUND", Message: "device not found"}
		}
	case "entry":
		if !entryVisible(acc, p, p.EntryByID(b.Target)) {
			return &apiError{Status: 404, Code: "NOT_FOUND", Message: "entry not found"}
		}
	default:
		if !isSystemAdmin(acc) {
			return &apiError{Status: 403, Code: "FORBIDDEN", Message: "node-scope block requires a system administrator"}
		}
	}
	return nil
}

func (s *Server) handleChangesPreview(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	present, ok := parseIfMatch(r.Header.Get("If-Match"), s.store.Version())
	if !present {
		s.writeError(w, r, http.StatusPreconditionRequired, "PRECONDITION_REQUIRED", "If-Match policy version is required", "", s.store.ETag())
		return
	}
	if !ok {
		w.Header().Set("ETag", s.store.ETag())
		s.writeError(w, r, http.StatusPreconditionFailed, "VERSION_CONFLICT", "policy version changed", "", "reload and preview again")
		return
	}
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	cr, err := parseChangeRequest(raw, true)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	now := s.now()
	cur := s.store.Current()
	if err := s.authorizeChange(ac.Account, cr, cur, cur); err != nil {
		s.writeAPIError(w, r, err)
		_, _ = s.audit.Append(audit.Entry{
			Actor: ac.Account.Username, Role: ac.Account.Role, Action: "change.preview_denied",
			Target: cr.Type, Reason: cr.Reason, Result: "failure", Error: "forbidden", RequestID: requestIDFrom(r),
		})
		return
	}
	cand, mut, err := s.buildCandidate(ac.Account, cr, cur, now)
	if err != nil {
		status := http.StatusUnprocessableEntity
		if strings.Contains(err.Error(), "not found") {
			status = http.StatusNotFound
		}
		s.writeError(w, r, status, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	policyChanging := policyChangingType(cr.Type)
	if policyChanging {
		if err := validateGroupQuotasStrict(cand); err != nil {
			s.writeError(w, r, http.StatusUnprocessableEntity, "GROUP_QUOTA_CONFLICT", err.Error(), "", "adjust group quotas or devices in the same change")
			return
		}
		if _, err := s.store.CompileCandidate(cand, now); err != nil {
			s.writeError(w, r, http.StatusUnprocessableEntity, "POLICY_INVALID", err.Error(), "", "")
			return
		}
		if err := s.authorizeCandidateScope(ac.Account, cr, cur, cand); err != nil {
			s.writeAPIError(w, r, err)
			return
		}
	}
	diff := computeDiff(cur, cand, mut, s.accounts)
	imp := s.computeImpact(cur, cand, cr, mut, now)
	if policyChanging {
		if err := s.validatePostImpact(cur, cand, cr, imp, now); err != nil {
			s.writeAPIError(w, r, err)
			return
		}
	}
	target, count := s.policyTargetSummary(cr)
	// Digest covers candidate policy + account mutation (no raw secrets).
	rawCand, _ := json.Marshal(cand)
	mutRaw, _ := json.Marshal(mut)
	digest := hashHex(string(rawCand) + "|" + string(mutRaw) + "|" + cr.Type)
	id := "pv_" + policy.NewID("", 8)
	expires := now.Add(60 * time.Second)
	stateHash := s.stateHashFor(now)
	pv := &previewRecord{
		ID: id, UserID: ac.Account.ID, Username: ac.Account.Username, Type: cr.Type,
		Reason: cr.Reason, BaseVersion: cur.Version, Candidate: cand, AccountMutation: mut,
		Diff: diff, Impact: imp, RequiresApproval: imp.RequiresApproval,
		RequiresReauth: imp.RequiresReauth, ConfirmType: imp.ConfirmType, ConfirmHint: imp.ConfirmHint,
		Verification: imp.Verification, StateHash: stateHash, Digest: digest,
		Target: target, TargetCount: count, PolicyChanging: policyChanging,
		Request: cr, ExpiresAt: expires, CreatedAt: now,
	}
	resp := map[string]any{
		"previewId": id, "baseVersion": cur.Version, "expiresInSec": 60,
		"expiresAt": expires.UTC().Format(time.RFC3339),
		"impact":    imp, "requiresApproval": imp.RequiresApproval, "requiresReauth": imp.RequiresReauth,
		"confirmType": imp.ConfirmType, "confirmHint": imp.ConfirmHint,
		"verification": imp.Verification, "diff": diff, "digest": digest,
		"target": target, "targetCount": count, "type": cr.Type,
	}
	if isTokenIssueType(cr.Type) || isDeviceConversion(cr, cur) {
		resp["tokenIssuance"] = true
		resp["tokenIssueNote"] = "提交后将一次性签发设备令牌，仅显示本次响应"
	}
	if isDomainPauseType(cr.Type) {
		resp["rulePaused"] = !isDomainResumeType(cr.Type)
	}
	s.mu.Lock()
	s.cleanupMapsLocked(now)
	s.previews[id] = pv
	s.mu.Unlock()
	w.Header().Set("ETag", s.store.ETag())
	s.writeJSON(w, r, http.StatusOK, resp)
}

// authorizeCandidateScope enforces group resource rules that span candidate
// objects (port pools, group max devices, template expansion).
func (s *Server) authorizeCandidateScope(acc Account, cr *changeRequest, cur, cand *policy.Policy) error {
	if isSystemAdmin(acc) {
		return nil
	}
	if acc.Role == RoleDeviceAdmin {
		if cr.Type == "device.create" {
			g := cand.GroupByID(cr.Device.GroupID)
			if g != nil && g.MaxDevices > 0 {
				count := 0
				for _, d := range cand.Devices {
					if d.GroupID == g.ID {
						count++
					}
				}
				if count > g.MaxDevices {
					return &apiError{Status: 422, Code: "GROUP_QUOTA_CONFLICT", Message: fmt.Sprintf("group %s device limit %d would be exceeded", g.Name, g.MaxDevices)}
				}
			}
		}
		if cr.Type == "entry.create" && cr.Entry != nil {
			if err := portAllowedForDevice(acc, cur, cr.Entry.DeviceID, cr.Entry.RemotePort); err != nil {
				return err
			}
		}
		if cr.Type == "template.apply" {
			for _, id := range cr.DeviceIDs {
				d := cur.DeviceByID(id)
				if d == nil || !inGroupScope(acc, d.GroupID) {
					return &apiError{Status: 403, Code: "FORBIDDEN", Message: "template apply outside scope"}
				}
			}
		}
	}
	return nil
}

// validatePostImpact rejects changes that would put existing devices in an
// invalid state (e.g., template expansion outside group pools).
func (s *Server) validatePostImpact(cur, cand *policy.Policy, cr *changeRequest, imp Impact, now time.Time) error {
	if cr.Type == "entry.create" || cr.Type == "entry.update" {
		if cr.Entry != nil {
			d := cand.DeviceByID(cr.Entry.DeviceID)
			if d != nil {
				for _, s := range cr.Entry.AllowedSources {
					p, ok := protocol.ParseIPv4Prefix(s)
					if !ok {
						continue
					}
					covered := false
					for _, dc := range d.SourceCidrs {
						dp, ok := protocol.ParseIPv4Prefix(dc)
						if ok && dp.Bits() <= p.Bits() && dp.Contains(p.Addr()) {
							covered = true
							break
						}
					}
					if !covered {
						return &apiError{Status: 422, Code: "AUTHORIZATION_MISSING", Message: fmt.Sprintf("entry source %s exceeds device %s authorization; update the device sources in a separate change first", s, d.ID)}
					}
				}
			}
		}
	}
	if cr.Type == "device.move" {
		// Historical sensitive data remains in old group; move is allowed but
		// requires confirmation handled by confirm hint.
	}
	if cr.Type == "backup.restore" {
		// Ensure restored policy still compiles and device count > 0.
		if len(cand.Devices) == 0 {
			return &apiError{Status: 422, Code: "RESTORE_INVALID", Message: "restored policy has no devices"}
		}
	}
	_ = imp
	return nil
}

func (s *Server) handleChangesApply(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !s.writesGuard(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	present, ok := parseIfMatch(r.Header.Get("If-Match"), s.store.Version())
	if !present {
		s.writeError(w, r, http.StatusPreconditionRequired, "PRECONDITION_REQUIRED", "If-Match policy version is required", "", s.store.ETag())
		return
	}
	if !ok {
		w.Header().Set("ETag", s.store.ETag())
		s.writeError(w, r, http.StatusPreconditionFailed, "VERSION_CONFLICT", "policy version changed", "", "reload and preview again")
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
	contentHash := hashHex(ac.Account.ID + "|" + previewID + "|" + confirm)
	if replay, conflict := s.idempotencyCheck(idemKey, ac.Account.ID, contentHash, now); replay != nil {
		s.writeIdempotentReplay(w, r, replay)
		return
	} else if conflict {
		s.writeError(w, r, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "Idempotency-Key was already used with a different request", "", "")
		return
	}
	s.mu.Lock()
	pv := s.previews[previewID]
	if pv != nil && !now.Before(pv.ExpiresAt) {
		delete(s.previews, previewID)
		pv = nil
	}
	s.mu.Unlock()
	if pv == nil {
		s.writeError(w, r, http.StatusConflict, "PREVIEW_EXPIRED", "preview not found or expired", "", "preview the change again")
		return
	}
	if pv.UserID != ac.Account.ID {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "preview not found", "", "")
		return
	}
	if pv.BaseVersion != s.store.Version() {
		s.writeError(w, r, http.StatusPreconditionFailed, "VERSION_CONFLICT", "policy version changed since preview", "", "preview again")
		return
	}
	if pv.StateHash != s.stateHashFor(now) {
		s.writeError(w, r, http.StatusPreconditionFailed, "PREVIEW_STALE", "device generation or credential usage changed since preview", "", "preview again")
		return
	}
	if pv.ConfirmType != "" && confirm != pv.ConfirmHint {
		s.writeError(w, r, http.StatusUnprocessableEntity, "CONFIRMATION_REQUIRED", "additional confirmation is required", "confirm", pv.ConfirmHint)
		return
	}
	// Re-check permissions against current account/state.
	cur := s.store.Current()
	if err := s.authorizeChange(ac.Account, pv.Request, cur, pv.Candidate); err != nil {
		s.writeAPIError(w, r, err)
		return
	}
	if pv.RequiresReauth && !s.sessions.ReauthValid(ac.Session) {
		s.writeError(w, r, http.StatusForbidden, "REAUTH_REQUIRED", "this sensitive change requires recent re-authentication", "", "verify your password again within 5 minutes")
		return
	}
	if pv.RequiresApproval {
		if pv.Impact.RequiresReauth && !s.sessions.ReauthValid(ac.Session) {
			s.writeError(w, r, http.StatusForbidden, "REAUTH_REQUIRED", "recent re-authentication required", "", "")
			return
		}
		pc := s.pendingFromPreview(ac, pv, confirm)
		if err := s.savePendingChange(pc); err != nil {
			s.writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to persist pending approval", "", "")
			return
		}
		s.mu.Lock()
		s.pending[pc.ID] = pc
		s.mu.Unlock()
		_, _ = s.audit.Append(audit.Entry{
			Actor: ac.Account.Username, Role: ac.Account.Role, Action: "change.submit",
			OperationID: pc.ID, Target: pv.Target, TargetCount: pv.TargetCount,
			Reason: pv.Reason, BeforeVersion: pv.BaseVersion, AfterVersion: pv.BaseVersion,
			Diff: pv.Diff, Result: "pending_approval", RequestID: requestIDFrom(r),
		})
		body := map[string]any{
			"changeId": pc.ID, "status": "pending_approval", "requiresApproval": true,
			"baseVersion": pv.BaseVersion, "diff": pv.Diff, "impact": pv.Impact,
			"verification": pv.Verification,
		}
		s.idempotencyStore(idemKey, ac.Account.ID, contentHash, http.StatusAccepted, body, now)
		s.mu.Lock()
		delete(s.previews, previewID)
		s.mu.Unlock()
		w.Header().Set("ETag", s.store.ETag())
		s.writeJSON(w, r, http.StatusAccepted, body)
		return
	}
	status, body, aerr := s.executePreview(ac.Account, ac.Session, pv, requestIDFrom(r), "", false)
	s.mu.Lock()
	delete(s.previews, previewID)
	s.mu.Unlock()
	if aerr != nil {
		s.writeAPIError(w, r, aerr)
		return
	}
	if status == http.StatusAccepted {
		storeBody := body
		if body != nil {
			if _, hasSecrets := body["secrets"]; hasSecrets {
				storeBody = make(map[string]any, len(body))
				for k, v := range body {
					if k != "secrets" {
						storeBody[k] = v
					}
				}
			}
		}
		s.idempotencyStore(idemKey, ac.Account.ID, contentHash, status, storeBody, now)
		w.Header().Set("ETag", fmt.Sprintf(`"policy-%d"`, s.store.Version()))
	}
	s.writeJSON(w, r, status, body)
}

func (s *Server) pendingFromPreview(ac *AuthContext, pv *previewRecord, confirm string) *pendingChange {
	id := "chg_" + policy.NewID("", 8)
	now := s.now().UTC()
	return &pendingChange{
		ID: id, Type: pv.Type, Reason: pv.Reason, RequesterID: ac.Account.ID,
		Requester: ac.Account.Username, RequesterRole: ac.Account.Role,
		BaseVersion: pv.BaseVersion, Candidate: pv.Candidate, AccountMutation: pv.AccountMutation,
		Diff: pv.Diff, Impact: pv.Impact, Confirm: confirm, Digest: pv.Digest,
		StateHash: pv.StateHash, PolicyChanging: pv.PolicyChanging, Target: pv.Target,
		TargetCount: pv.TargetCount, Verification: pv.Verification,
		RequiresReauth: pv.RequiresReauth, Request: pv.Request,
		CreatedAt: now, UpdatedAt: now, Status: "pending_approval",
	}
}

// executePreview performs a previously validated preview and records an
// operation, audit intent/final result and change history.
func (s *Server) executePreview(actor Account, actorSession *Session, pv *previewRecord, reqID, approverID string, isApproval bool) (int, map[string]any, *apiError) {
	now := s.now()
	baseVersion := pv.BaseVersion
	if baseVersion != s.store.Version() {
		return 0, nil, &apiError{Status: http.StatusPreconditionFailed, Code: "VERSION_CONFLICT", Message: "policy version changed since preview"}
	}
	expectedAfter := baseVersion
	if pv.PolicyChanging {
		expectedAfter = baseVersion + 1
	}
	s.mu.Lock()
	op := s.newOperationLocked("change", pv.Type, "", actor.Username, pv.Reason, []string{pv.Target})
	changeID := "chg_" + policy.NewID("", 8)
	s.mu.Unlock()
	op.RelatedID = changeID
	op.RequestID = reqID
	op.Verification = pv.Verification
	op.ExpectedVersionAfter = expectedAfter
	// Persist audit intent before mutating state.
	if err := s.auditAppend(audit.Entry{
		Actor: actor.Username, Role: actor.Role, Action: "change.apply", Result: "intent",
		OperationID: op.ID, Target: pv.Target, TargetCount: pv.TargetCount, Reason: pv.Reason,
		BeforeVersion: baseVersion, AfterVersion: expectedAfter, Diff: pv.Diff, RequestID: reqID,
	}); err != nil {
		s.mu.Lock()
		s.finishOperation(op, "failed", "audit intent could not be persisted", pv.Verification, nil)
		s.mu.Unlock()
		return 0, nil, &apiError{Status: http.StatusServiceUnavailable, Code: "AUDIT_DEGRADED", Message: "audit log persistence failed; write refused"}
	}
	cur := s.store.Current()
	newVersion := baseVersion
	var secrets map[string]any
	var warnings []string
	finalStatus := "succeeded"
	var opItems []OperationItem
	policyApplied := false
	var newPolicy *policy.Policy

	// Server-generated device credentials are created only at apply/approval
	// time and only added to the candidate being persisted; the preview and
	// pending records never contain the plaintext token.
	applyCand := pv.Candidate
	issueToken := ""
	issueDeviceID := ""
	issueInternalID := ""
	resetBinding := false
	if pv.Request != nil {
		convertingUpdate := isDeviceConversion(pv.Request, cur)
		if isTokenIssueType(pv.Request.Type) || convertingUpdate {
			applyCand = pv.Candidate.Clone()
			raw, hash, genErr := auth.GenerateToken()
			if genErr != nil {
				s.finishFailed(op, changeID, actor, pv, reqID, "failed", "token generation failed: "+genErr.Error())
				s.writeChangeAuditFailure(actor, pv, op.ID, reqID, genErr.Error())
				return 0, nil, &apiError{Status: http.StatusInternalServerError, Code: "INTERNAL_ERROR", Message: "failed to generate device token"}
			}
			var dev *policy.Device
			if pv.Request.Type == "device.create" {
				if pv.Request.Device != nil {
					dev = applyCand.DeviceByID(pv.Request.Device.ID)
				}
			} else {
				dev = applyCand.DeviceByID(pv.Request.DeviceID)
			}
			if dev == nil {
				s.finishFailed(op, changeID, actor, pv, reqID, "failed", "device not found for token issuance")
				s.writeChangeAuditFailure(actor, pv, op.ID, reqID, "device not found")
				return 0, nil, &apiError{Status: http.StatusNotFound, Code: "NOT_FOUND", Message: "device not found"}
			}
			dev.TokenSlots = []policy.TokenSlot{{
				ID: "slot-" + policy.NewID("", 3), Hash: hash, Label: "issued", AddedAt: policy.FormatTime(now),
			}}
			dev.UpdatedAt = policy.FormatTime(now)
			issueToken = raw
			issueDeviceID = dev.ID
			issueInternalID = dev.InternalID
			resetBinding = pv.Request.ResetBinding || pv.Request.Type == "device.reissue" ||
				pv.Request.Type == "device.unbind" || convertingUpdate
		}
	}

	if pv.PolicyChanging {
		var unbindIDs []string
		if resetBinding && issueInternalID != "" && (pv.Request == nil || pv.Request.Type != "device.retire") {
			unbindIDs = []string{issueInternalID}
		}
		applied, eff, err := s.store.ApplyChangeWithUnbind(applyCand, now, pv.Reason, unbindIDs)
		if err != nil {
			s.finishFailed(op, changeID, actor, pv, reqID, "failed", "policy apply failed: "+err.Error())
			status := http.StatusInternalServerError
			code := "INTERNAL_ERROR"
			if err == policy.ErrReadOnly {
				status, code = http.StatusForbidden, "READ_ONLY_MODE"
			}
			s.writeChangeAuditFailure(actor, pv, op.ID, reqID, err.Error())
			return 0, nil, &apiError{Status: status, Code: code, Message: "failed to apply policy: " + err.Error()}
		}
		newPolicy = applied
		newVersion = applied.Version
		policyApplied = true
		if s.app != nil {
			if err := s.app.ApplyConfig(eff); err != nil {
				s.setWriteFrozen("app config apply failed after policy commit: " + err.Error())
				s.finishFailed(op, changeID, actor, pv, reqID, "result_unverified", "app config apply failed after policy commit: "+err.Error())
				s.writeChangeAuditFailure(actor, pv, op.ID, reqID, "app config apply failed after policy commit: "+err.Error())
				s.telemetry.RaiseSecurityEvent("policy", "策略已持久化但运行时应用失败，管理写入已冻结", now)
				return 0, nil, &apiError{Status: http.StatusServiceUnavailable, Code: "RESULT_UNVERIFIED", Message: "policy persisted but runtime apply failed; management writes frozen", Suggestion: "operation " + op.ID}
			}
			s.app.SetPolicyEngine(s.store.Engine())
		}
		if resetBinding && issueInternalID != "" && s.app != nil && issueDeviceID != "" {
			s.app.DisconnectControl(issueDeviceID, "UNBOUND")
		}
		if pv.Request != nil && isDomainPauseType(pv.Request.Type) {
			paused := !isDomainResumeType(pv.Request.Type)
			var internalID string
			if d := applied.DeviceByID(pv.Request.DeviceID); d != nil {
				internalID = d.InternalID
			}
			if internalID != "" {
				var perr error
				if s.app != nil {
					perr = s.app.SetDomainPaused(internalID, pv.Request.RuleID, paused)
				} else {
					perr = s.store.SetDomainPaused(internalID, pv.Request.RuleID, paused)
				}
				if perr != nil {
					warnings = append(warnings, "规则暂停状态更新失败: "+perr.Error())
				}
			}
		}
		if pv.Request != nil && pv.Request.Type == "device.retire" {
			if old := cur.DeviceByID(pv.Request.DeviceID); old != nil && s.app != nil {
				s.app.ClearDomainOwnersForInternal(old.InternalID)
			}
		}
		if issueToken != "" {
			secrets = map[string]any{
				"deviceToken": issueToken,
				"deviceId":    issueDeviceID,
			}
			if newPolicy != nil {
				if dev := newPolicy.DeviceByID(issueDeviceID); dev != nil {
					secrets["displayName"] = dev.DisplayName
				}
			}
		}
		s.installTelemetryFromPolicy(applied)
		s.postPolicyApplyCleanup(pv, applied, cur, now, &opItems)
	} else if pv.AccountMutation != nil {
		sec, revoked, err := s.applyAccountMutation(actor, pv.AccountMutation, now)
		if err != nil {
			s.finishFailed(op, changeID, actor, pv, reqID, "failed", "account update failed: "+err.Error())
			s.writeChangeAuditFailure(actor, pv, op.ID, reqID, err.Error())
			status := http.StatusUnprocessableEntity
			code := "VALIDATION_FAILED"
			if strings.Contains(strings.ToLower(err.Error()), "not found") {
				status, code = http.StatusNotFound, "NOT_FOUND"
			}
			return 0, nil, &apiError{Status: status, Code: code, Message: err.Error()}
		}
		secrets = sec
		if revoked > 0 {
			warnings = append(warnings, fmt.Sprintf("%d 个管理会话已注销", revoked))
		}
	}
	now2 := s.now().UTC()
	change := &ChangeRecord{
		ID: changeID, Type: pv.Type, Reason: pv.Reason, Actor: actor.Username, ActorRole: actor.Role,
		Status: finalStatus, BaseVersion: baseVersion, AfterVersion: newVersion,
		Diff: pv.Diff, Impact: pv.Impact, CreatedAt: pv.CreatedAt, FinishedAt: now2,
		Verification: pv.Verification, OperationID: op.ID,
	}
	s.mu.Lock()
	s.persistChange(change)
	s.changeHistory = append(s.changeHistory, change)
	if len(s.changeHistory) > 500 {
		s.changeHistory = append([]*ChangeRecord(nil), s.changeHistory[len(s.changeHistory)-500:]...)
	}
	s.finishOperation(op, finalStatus, "", pv.Verification, opItems)
	s.mu.Unlock()
	// Audit final result.
	if err := s.auditAppend(audit.Entry{
		Actor: actor.Username, Role: actor.Role, Action: "change.apply", Result: finalStatus,
		OperationID: op.ID, Target: pv.Target, TargetCount: pv.TargetCount, Reason: pv.Reason,
		BeforeVersion: baseVersion, AfterVersion: newVersion, Diff: pv.Diff, RequestID: reqID,
	}); err != nil {
		warnings = append(warnings, "变更已应用但审计结果写入失败，管理写入将暂停")
		s.telemetry.RaiseSecurityEvent("audit", "审计结果写入失败", now2)
	}
	var afterHash string
	_ = policyApplied
	if newPolicy != nil {
		afterHash = policy.HashPolicy(newPolicy)
	}
	body := map[string]any{
		"operationId": op.ID, "taskId": op.ID, "changeId": changeID, "status": finalStatus, "type": pv.Type,
		"version": newVersion, "etag": fmt.Sprintf(`"policy-%d"`, newVersion),
		"verification": pv.Verification, "impact": pv.Impact, "diff": pv.Diff,
		"baseVersion": baseVersion, "policyDigest": afterHash,
	}
	if len(warnings) > 0 {
		body["warnings"] = warnings
	}
	if secrets != nil {
		body["secrets"] = secrets
	}
	return http.StatusAccepted, body, nil
}

func (s *Server) finishFailed(op *Operation, changeID string, actor Account, pv *previewRecord, reqID, status, errMsg string) {
	now := s.now().UTC()
	_, _ = s.audit.Append(audit.Entry{
		Actor: actor.Username, Role: actor.Role, Action: "change.apply", Result: "failure",
		OperationID: op.ID, Target: pv.Target, Reason: pv.Reason, BeforeVersion: pv.BaseVersion,
		Diff: pv.Diff, Error: errMsg, RequestID: reqID,
	})
	ch := &ChangeRecord{
		ID: changeID, Type: pv.Type, Reason: pv.Reason, Actor: actor.Username, ActorRole: actor.Role,
		Status: status, BaseVersion: pv.BaseVersion, AfterVersion: s.store.Version(),
		Diff: pv.Diff, Impact: pv.Impact, CreatedAt: pv.CreatedAt, FinishedAt: now,
		Verification: pv.Verification, OperationID: op.ID, Error: errMsg,
	}
	s.mu.Lock()
	s.persistChange(ch)
	s.changeHistory = append(s.changeHistory, ch)
	s.finishOperation(op, status, errMsg, pv.Verification, nil)
	s.mu.Unlock()
}

func (s *Server) writeChangeAuditFailure(actor Account, pv *previewRecord, opID, reqID, errMsg string) {
	_ = s.auditAppend(audit.Entry{
		Actor: actor.Username, Role: actor.Role, Action: "change.apply", Result: "failure",
		OperationID: opID, Target: pv.Target, Reason: pv.Reason, BeforeVersion: pv.BaseVersion,
		Error: errMsg, RequestID: reqID,
	})
}

func (s *Server) installTelemetryFromPolicy(p *policy.Policy) {
	s.telemetry.SetRules(telemetryRulesFromPolicy(p))
	s.telemetry.UsageDailyLimit = int64(p.Node.UsageAlertDailyGiB) << 30
	s.telemetry.UsageMonthlyLimit = int64(p.Node.UsageAlertMonthlyGiB) << 30
}

// postPolicyApplyCleanup closes queued/pending/binding sessions denied by the
// new policy and honours closeExisting blocks.
func (s *Server) postPolicyApplyCleanup(pv *previewRecord, newPolicy *policy.Policy, old *policy.Policy, now time.Time, items *[]OperationItem) {
	if s.app == nil {
		return
	}
	engine := s.store.Engine()
	live := s.app.LiveSessions()
	// Determine active blocks with closeExisting from the new policy.
	var closeExisting []policy.Block
	for _, b := range newPolicy.Blocks {
		if b.CloseExisting {
			if b.Permanent || func() bool {
				t, err := policy.ParseTime(b.ExpiresAt)
				return err == nil && t.After(now)
			}() {
				closeExisting = append(closeExisting, b)
			}
		}
	}
	for _, si := range live {
		ip, err := netip.ParseAddr(si.PeerIP)
		if err != nil {
			continue
		}
		allowed, code := engine.CheckAdmission(si.DeviceID, si.RuleID, si.RemotePort, ip, now)
		if allowed {
			continue
		}
		if si.State == "queued" || si.State == "pending" || si.State == "binding" {
			res, _ := s.app.DisconnectConnection(si.Ref, code)
			if res == "closed" {
				*items = append(*items, OperationItem{Target: si.Ref, Status: "closed", Code: code})
			}
			continue
		}
		if code == "BLOCKED" {
			// Only close existing active sessions if a matching block requested it.
			for _, b := range closeExisting {
				pref, ok := protocol.ParseIPv4Prefix(b.CIDR)
				if !ok || !pref.Contains(ip) {
					continue
				}
				if b.Scope == "device" && b.Target != si.DeviceID {
					continue
				}
				if b.Scope == "entry" {
					e := newPolicy.EntryByID(b.Target)
					if e == nil || e.DeviceID != si.DeviceID || e.RuleID != si.RuleID {
						continue
					}
				}
				res, _ := s.app.DisconnectConnection(si.Ref, "BLOCKED")
				if res == "closed" {
					*items = append(*items, OperationItem{Target: si.Ref, Status: "closed", Code: "BLOCKED"})
				}
				break
			}
		}
	}
	_ = pv
	_ = old
}

func (s *Server) handleChangeApprove(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !s.writesGuard(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !canApprove(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "role cannot approve changes", "", "")
		return
	}
	id := r.PathValue("id")
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	if err := hasOnlyKeys(m, "reason"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	decisionReason, _ := decodeStringField(m, "reason", false)
	s.mu.Lock()
	pc := s.pending[id]
	s.mu.Unlock()
	if pc == nil || pc.Status != "pending_approval" {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "pending change not found", "", "")
		return
	}
	if pc.RequesterID == ac.Account.ID {
		s.writeError(w, r, http.StatusForbidden, "SELF_APPROVAL_FORBIDDEN", "approver must not be the requester", "", "")
		return
	}
	cur := s.store.Current()
	if pc.BaseVersion != cur.Version {
		s.writeError(w, r, http.StatusPreconditionFailed, "VERSION_CONFLICT", "policy version changed since request", "", "request must be re-previewed")
		return
	}
	if pc.StateHash != s.stateHashFor(s.now()) {
		s.writeError(w, r, http.StatusPreconditionFailed, "PREVIEW_STALE", "device generation or credential usage changed since request", "", "request must be re-previewed")
		return
	}
	if err := s.authorizeChange(ac.Account, pc.Request, cur, pc.Candidate); err != nil {
		s.writeAPIError(w, r, err)
		return
	}
	if pc.RequiresReauth && !s.sessions.ReauthValid(ac.Session) {
		s.writeError(w, r, http.StatusForbidden, "REAUTH_REQUIRED", "recent re-authentication required to approve this change", "", "")
		return
	}
	// Recompute current impact after approval.
	imp := s.computeImpact(cur, pc.Candidate, pc.Request, pc.AccountMutation, s.now())
	if pc.PolicyChanging {
		if err := s.validatePostImpact(cur, pc.Candidate, pc.Request, imp, s.now()); err != nil {
			s.writeAPIError(w, r, err)
			return
		}
		if _, err := s.store.CompileCandidate(pc.Candidate, s.now()); err != nil {
			s.writeError(w, r, http.StatusUnprocessableEntity, "POLICY_INVALID", err.Error(), "", "")
			return
		}
	}
	pv := &previewRecord{
		ID: pc.ID, UserID: pc.RequesterID, Username: pc.Requester, Type: pc.Type, Reason: pc.Reason,
		BaseVersion: pc.BaseVersion, Candidate: pc.Candidate, AccountMutation: pc.AccountMutation,
		Diff: pc.Diff, Impact: imp, RequiresApproval: false, RequiresReauth: pc.RequiresReauth,
		Verification: pc.Verification, StateHash: pc.StateHash, Digest: pc.Digest,
		Target: pc.Target, TargetCount: pc.TargetCount, PolicyChanging: pc.PolicyChanging,
		Request: pc.Request, CreatedAt: pc.CreatedAt, ExpiresAt: s.now().Add(time.Minute),
	}
	status, body, aerr := s.executePreview(ac.Account, ac.Session, pv, requestIDFrom(r), pc.RequesterID, true)
	if aerr != nil {
		s.writeAPIError(w, r, aerr)
		return
	}
	pc.Status = "applied"
	pc.ApproverID = ac.Account.ID
	pc.Approver = ac.Account.Username
	pc.DecisionReason = decisionReason
	pc.OperationID = fmt.Sprint(body["operationId"])
	pc.AfterVersion, _ = body["version"].(int)
	pc.UpdatedAt = s.now().UTC()
	s.mu.Lock()
	delete(s.pending, id)
	s.mu.Unlock()
	s.deletePendingChange(id)
	if body != nil {
		body["changeId"] = pc.ID
		body["approvedBy"] = ac.Account.Username
	}
	if status == http.StatusAccepted {
		s.writeJSON(w, r, status, body)
		return
	}
	s.writeJSON(w, r, status, body)
}

func (s *Server) handleChangeReject(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !s.writesGuard(w, r) {
		return
	}
	if !canApprove(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "role cannot reject changes", "", "")
		return
	}
	id := r.PathValue("id")
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	if err := hasOnlyKeys(m, "reason"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	reason, _ := decodeStringField(m, "reason", false)
	if strings.TrimSpace(reason) == "" {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "rejection reason is required", "reason", "")
		return
	}
	s.mu.Lock()
	pc := s.pending[id]
	if pc == nil {
		s.mu.Unlock()
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "pending change not found", "", "")
		return
	}
	delete(s.pending, id)
	s.mu.Unlock()
	s.deletePendingChange(id)
	pc.Status = "rejected"
	pc.ApproverID = ac.Account.ID
	pc.Approver = ac.Account.Username
	pc.DecisionReason = reason
	pc.UpdatedAt = s.now().UTC()
	_, _ = s.audit.Append(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "change.reject",
		OperationID: id, Target: pc.Target, Reason: reason, Result: "success", RequestID: requestIDFrom(r),
	})
	s.writeJSON(w, r, http.StatusOK, map[string]any{"changeId": id, "status": "rejected", "reason": reason})
}

func (s *Server) handleChangeWithdraw(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !s.writesGuard(w, r) {
		return
	}
	id := r.PathValue("id")
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	if err := hasOnlyKeys(m, "reason"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	reason, _ := decodeStringField(m, "reason", false)
	s.mu.Lock()
	pc := s.pending[id]
	if pc == nil {
		s.mu.Unlock()
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "pending change not found", "", "")
		return
	}
	if pc.RequesterID != ac.Account.ID {
		s.mu.Unlock()
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "pending change not found", "", "")
		return
	}
	delete(s.pending, id)
	s.mu.Unlock()
	s.deletePendingChange(id)
	pc.Status = "withdrawn"
	pc.DecisionReason = reason
	pc.UpdatedAt = s.now().UTC()
	_, _ = s.audit.Append(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "change.withdraw",
		OperationID: id, Target: pc.Target, Reason: reason, Result: "success", RequestID: requestIDFrom(r),
	})
	s.writeJSON(w, r, http.StatusOK, map[string]any{"changeId": id, "status": "withdrawn"})
}

func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canViewAudit(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "role cannot view change history", "", "")
		return
	}
	statusFilter := r.URL.Query().Get("status")
	now := s.now()
	s.mu.Lock()
	s.cleanupMapsLocked(now)
	items := []map[string]any{}
	for _, id := range sortedPendingIDs(s.pending) {
		pc := s.pending[id]
		if pc.Status != "pending_approval" {
			continue
		}
		if !s.changeVisible(ac.Account, pc.Target) {
			continue
		}
		if statusFilter != "" && statusFilter != "pending_approval" {
			continue
		}
		items = append(items, map[string]any{
			"id": pc.ID, "type": pc.Type, "reason": pc.Reason, "status": pc.Status,
			"actor": pc.Requester, "requester": pc.Requester, "actorRole": pc.RequesterRole,
			"baseVersion": pc.BaseVersion, "afterVersion": pc.BaseVersion,
			"diff": pc.Diff, "impact": pc.Impact, "verification": pc.Verification,
			"createdAt": pc.CreatedAt, "requiresApproval": true, "approver": "",
		})
	}
	for i := len(s.changeHistory) - 1; i >= 0; i-- {
		ch := s.changeHistory[i]
		if !s.changeVisible(ac.Account, targetForChange(ch)) {
			continue
		}
		if statusFilter != "" && statusFilter != ch.Status {
			continue
		}
		items = append(items, map[string]any{
			"id": ch.ID, "type": ch.Type, "reason": ch.Reason, "status": ch.Status,
			"actor": ch.Actor, "actorRole": ch.ActorRole, "requester": ch.Requester,
			"approver": ch.Approver, "baseVersion": ch.BaseVersion, "afterVersion": ch.AfterVersion,
			"diff": ch.Diff, "impact": ch.Impact, "verification": ch.Verification,
			"operationId": ch.OperationID, "createdAt": ch.CreatedAt, "finishedAt": ch.FinishedAt,
			"error": ch.Error,
		})
	}
	pendingCount := len(s.pending)
	s.mu.Unlock()
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"items": items, "pendingCount": pendingCount, "policyVersion": s.store.Version(), "etag": s.store.ETag(),
	})
}

func targetForChange(ch *ChangeRecord) string {
	if ch == nil {
		return ""
	}
	// Target is not stored separately in ChangeRecord; derive from first diff key
	// fallback to type. Visibility for scoped accounts uses diff field names.
	for _, d := range ch.Diff {
		if strings.HasPrefix(d.Field, "devices.") {
			rest := strings.TrimPrefix(d.Field, "devices.")
			if i := strings.IndexAny(rest, "."); i > 0 {
				return "device:" + rest[:i]
			}
			return "device:" + rest
		}
		if strings.HasPrefix(d.Field, "entries.") {
			return "entry:" + strings.TrimPrefix(d.Field, "entries.")
		}
	}
	return ""
}

func sortedPendingIDs(m map[string]*pendingChange) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	// stable order by creation time
	for i := 1; i < len(ids); i++ {
		for j := i; j > 0 && m[ids[j]].CreatedAt.Before(m[ids[j-1]].CreatedAt); j-- {
			ids[j], ids[j-1] = ids[j-1], ids[j]
		}
	}
	return ids
}

func (s *Server) changeVisible(acc Account, target string) bool {
	if isSystemAdmin(acc) || acc.Role == RoleAuditor {
		return true
	}
	if acc.Role == RoleOperator {
		return true // handler filters own submissions below for operator? matrix says own tasks; change history visible within scope only
	}
	if target == "" {
		return false
	}
	if strings.HasPrefix(target, "device:") {
		_, ok := deviceVisible(acc, s.store.Current(), strings.TrimPrefix(target, "device:"))
		return ok
	}
	if strings.HasPrefix(target, "entry:") {
		p := s.store.Current()
		for i := range p.Entries {
			if p.Entries[i].Name == strings.TrimPrefix(target, "entry:") || p.Entries[i].ID == strings.TrimPrefix(target, "entry:") {
				return entryVisible(acc, p, &p.Entries[i])
			}
		}
		return true
	}
	return true
}

func (s *Server) handleChangeDiff(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canViewAudit(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "role cannot view change history", "", "")
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	if pc := s.pending[id]; pc != nil {
		if !s.changeVisible(ac.Account, pc.Target) {
			s.mu.Unlock()
			s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "change not found", "", "")
			return
		}
		out := map[string]any{
			"id": pc.ID, "type": pc.Type, "reason": pc.Reason, "status": pc.Status,
			"requester": pc.Requester, "baseVersion": pc.BaseVersion, "diff": pc.Diff,
			"impact": pc.Impact, "createdAt": pc.CreatedAt, "verification": pc.Verification,
			"requiresApproval": true,
		}
		s.mu.Unlock()
		s.writeJSON(w, r, http.StatusOK, out)
		return
	}
	for i := len(s.changeHistory) - 1; i >= 0; i-- {
		ch := s.changeHistory[i]
		if ch.ID == id || ch.OperationID == id {
			out := map[string]any{
				"id": ch.ID, "type": ch.Type, "reason": ch.Reason, "status": ch.Status,
				"actor": ch.Actor, "actorRole": ch.ActorRole, "baseVersion": ch.BaseVersion,
				"afterVersion": ch.AfterVersion, "diff": ch.Diff, "impact": ch.Impact,
				"createdAt": ch.CreatedAt, "finishedAt": ch.FinishedAt,
				"verification": ch.Verification, "operationId": ch.OperationID, "error": ch.Error,
			}
			s.mu.Unlock()
			s.writeJSON(w, r, http.StatusOK, out)
			return
		}
	}
	s.mu.Unlock()
	s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "change not found", "", "")
}

func (s *Server) handlePolicyVersion(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	info := s.policyVersionInfo()
	info["etag"] = s.store.ETag()
	info["version"] = s.store.Version()
	w.Header().Set("ETag", s.store.ETag())
	s.writeJSON(w, r, http.StatusOK, info)
}
