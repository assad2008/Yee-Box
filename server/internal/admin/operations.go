package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"yeebox/server/internal/audit"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
)

var validPendingID = regexp.MustCompile(`^chg_[a-z0-9]{8,40}$`)

func (s *Server) auditAppend(e audit.Entry) error {
	_, err := s.audit.Append(e)
	if err != nil {
		s.log.Error("audit_write_failed", "event", "audit_write_failed", "error", err.Error())
		s.telemetry.RaiseSecurityEvent("audit", "审计写入失败："+err.Error(), s.now())
	}
	return err
}

func (s *Server) setWriteFrozen(reason string) {
	s.mu.Lock()
	if reason != "" {
		s.log.Error("management_writes_frozen", "event", "management_writes_frozen", "reason", reason)
	}
	s.writeFrozenReason = reason
	s.mu.Unlock()
}

func (s *Server) writesGuard(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Mode == ModeReadOnly {
		s.writeError(w, r, http.StatusForbidden, "READ_ONLY_MODE", "management server is read-only", "", "")
		return false
	}
	s.mu.Lock()
	frozen := s.writeFrozenReason
	s.mu.Unlock()
	if frozen != "" {
		s.writeError(w, r, http.StatusServiceUnavailable, "WRITE_FROZEN", "management writes are frozen after an unverified result", "", "inspect operations and restart or reconcile before writing again")
		return false
	}
	if s.audit.Degraded() {
		s.telemetry.RaiseSecurityEvent("audit", "审计无法持久化，已暂停管理写入", s.now())
		s.writeError(w, r, http.StatusServiceUnavailable, "AUDIT_DEGRADED", "audit log persistence failed; configuration writes are refused", "", "restore disk space or permissions and verify the audit log")
		return false
	}
	return true
}

func (s *Server) newOperationLocked(kind, typ, action, requestedBy, reason string, targets []string) *Operation {
	s.opSeq++
	id := fmt.Sprintf("op_%d_%s", s.now().Unix(), policy.NewID("", 4))
	op := &Operation{
		ID: id, Kind: kind, Type: typ, Action: action, Status: "running",
		RequestedBy: requestedBy, Reason: reason, Targets: append([]string{}, targets...),
		CreatedAt: s.now().UTC(), StartedAt: s.now().UTC(),
	}
	s.operations[id] = op
	s.opOrder = append(s.opOrder, id)
	if len(s.opOrder) > 1000 {
		old := s.opOrder[0]
		s.opOrder = s.opOrder[1:]
		delete(s.operations, old)
	}
	return op
}

func (s *Server) finishOperation(op *Operation, status, errMsg, verification string, items []OperationItem) {
	now := s.now().UTC()
	op.Status = status
	op.Error = errMsg
	op.Verification = verification
	op.Items = items
	op.FinishedAt = now
	op.CanCancel = false
	s.persistOperation(op)
}

func (s *Server) recordFailure(err error) {
	if err != nil {
		s.log.Error("SQLite record write failed", "error", err)
		s.writeFrozenReason = "SQLite record write failed"
	}
}
func (s *Server) persistOperation(op *Operation) {
	raw, err := json.Marshal(op)
	if err == nil {
		_, err = s.db.Exec("INSERT OR REPLACE INTO operations VALUES(?,?,?)", op.ID, op.CreatedAt.UnixNano(), raw)
	}
	s.recordFailure(err)
}
func (s *Server) persistChange(ch *ChangeRecord) {
	b, err := json.Marshal(ch)
	if err == nil {
		_, err = s.db.Exec("INSERT OR REPLACE INTO changes VALUES(?,?)", ch.ID, b)
	}
	s.recordFailure(err)
}
func (s *Server) savePendingChange(pc *pendingChange) error {
	b, err := json.Marshal(pc)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("INSERT OR REPLACE INTO pending VALUES(?,?)", pc.ID, b)
	return err
}
func (s *Server) deletePendingChange(id string) {
	_, err := s.db.Exec("DELETE FROM pending WHERE id=?", id)
	if err != nil {
		s.setWriteFrozen("SQLite approval delete failed")
	}
}

func (s *Server) cleanupMapsLocked(now time.Time) {
	for id, pv := range s.previews {
		if !now.Before(pv.ExpiresAt) {
			delete(s.previews, id)
		}
	}
	for id, ap := range s.actionPrevs {
		if !now.Before(ap.ExpiresAt) {
			delete(s.actionPrevs, id)
		}
	}
	for k, rec := range s.idem {
		if !now.Before(rec.ExpiresAt) {
			delete(s.idem, k)
		}
	}
	for id, ex := range s.exports {
		if !now.Before(ex.ExpiresAt) {
			delete(s.exports, id)
			_ = os.Remove(ex.Path)
		}
	}
}

// idempotencyCheck returns (replay, conflict). replay is non-nil when the same
// key+user+content was already processed.
func (s *Server) idempotencyCheck(key, userID, contentHash string, now time.Time) (replay *idempotencyRecord, conflict bool) {
	var out *idempotencyRecord
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupMapsLocked(now)
	rec := s.idem[key]
	if rec == nil {
		return nil, false
	}
	if rec.UserID != userID || rec.ContentHash != contentHash {
		return nil, true
	}
	cp := *rec
	cp.Body = copyMap(rec.Body)
	out = &cp
	return out, false
}

func (s *Server) idempotencyStore(key, userID, contentHash string, status int, body map[string]any, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean := copyMap(body)
	delete(clean, "requestId")
	delete(clean, "sampledAt")
	delete(clean, "secrets")
	s.idem[key] = &idempotencyRecord{
		Key: key, UserID: userID, ContentHash: contentHash, Status: status,
		Body: clean, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}
	b, err := json.Marshal(s.idem[key])
	if err == nil {
		_, err = s.db.Exec("INSERT OR REPLACE INTO replay VALUES(?,?,?)", key, now.Add(24*time.Hour).Unix(), b)
	}
	s.recordFailure(err)
}

func copyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (s *Server) writeIdempotentReplay(w http.ResponseWriter, r *http.Request, rec *idempotencyRecord) {
	w.Header().Set("Idempotency-Replayed", "true")
	s.writeJSON(w, r, rec.Status, copyMap(rec.Body))
}

// parseIfMatch validates the quoted policy ETag from an If-Match header.
func parseIfMatch(h string, version int) (present bool, ok bool) {
	h = strings.TrimSpace(h)
	if h == "" {
		return false, false
	}
	want := strconv.Quote(fmt.Sprintf("policy-%d", version))
	return true, h == want
}

func (s *Server) policyVersionInfo() map[string]any {
	return map[string]any{
		"version": s.store.Version(), "etag": s.store.ETag(),
		"policyDigest": policy.HashPolicy(s.store.Current()),
		"ephemeral":    s.store.Ephemeral(),
	}
}

// scopeChangeVisible approximates scoped visibility for audit/change records.
func (s *Server) scopeChangeVisible(acc Account, target string) bool {
	if isSystemAdmin(acc) || acc.Role == RoleAuditor {
		return true
	}
	p := s.store.Current()
	if strings.HasPrefix(target, "device:") {
		_, ok := deviceVisible(acc, p, strings.TrimPrefix(target, "device:"))
		return ok
	}
	if strings.HasPrefix(target, "entry:") {
		e := p.EntryByID(strings.TrimPrefix(target, "entry:"))
		return entryVisible(acc, p, e)
	}
	if strings.HasPrefix(target, "group:") {
		return inGroupScope(acc, strings.TrimPrefix(target, "group:"))
	}
	if strings.HasPrefix(target, "account:") {
		return isSystemAdmin(acc)
	}
	return isSystemAdmin(acc)
}

// validateGroupQuotas enforces group device/quota limits against a candidate.
func validateGroupQuotas(cand *policy.Policy, now time.Time) []string {
	var warnings []string
	type usage struct {
		devices  int
		rules    int
		sessions int
	}
	uses := map[string]*usage{}
	for i := range cand.Devices {
		d := &cand.Devices[i]
		if d.GroupID == "" {
			continue
		}
		u := uses[d.GroupID]
		if u == nil {
			u = &usage{}
			uses[d.GroupID] = u
		}
		u.devices++
		if d.MaxRules > 0 {
			u.rules += d.MaxRules
		}
		if d.MaxSessions > 0 {
			u.sessions += d.MaxSessions
		}
	}
	for i := range cand.Groups {
		g := &cand.Groups[i]
		u := uses[g.ID]
		if u == nil {
			continue
		}
		if g.MaxDevices > 0 && u.devices > g.MaxDevices {
			warnings = append(warnings, fmt.Sprintf("组 %s 设备数 %d 超过上限 %d", g.Name, u.devices, g.MaxDevices))
		}
		if g.MaxRulesTotal > 0 && u.rules > g.MaxRulesTotal {
			warnings = append(warnings, fmt.Sprintf("组 %s 规则额度 %d 超过上限 %d", g.Name, u.rules, g.MaxRulesTotal))
		}
		if g.MaxSessionsTotal > 0 && u.sessions > g.MaxSessionsTotal {
			warnings = append(warnings, fmt.Sprintf("组 %s 会话额度 %d 超过上限 %d", g.Name, u.sessions, g.MaxSessionsTotal))
		}
		// Group allowed sources must cover each device's authorized sources.
		if len(g.AllowedSourceCidrs) > 0 {
			for i := range cand.Devices {
				d := &cand.Devices[i]
				if d.GroupID != g.ID {
					continue
				}
				for _, dc := range d.SourceCidrs {
					dp, ok := protocol.ParseIPv4Prefix(dc)
					if !ok {
						continue
					}
					covered := false
					for _, gc := range g.AllowedSourceCidrs {
						gp, ok := protocol.ParseIPv4Prefix(gc)
						if ok && gp.Bits() <= dp.Bits() && gp.Contains(dp.Addr()) {
							covered = true
							break
						}
					}
					if !covered {
						warnings = append(warnings, fmt.Sprintf("设备 %s 来源 %s 超出组 %s 允许范围", d.ID, dc, g.Name))
						break
					}
				}
			}
		}
	}
	return warnings
}

// applyGroupQuotaValidation returns error when candidate violates group quotas.
func validateGroupQuotasStrict(cand *policy.Policy) error {
	issues := validateGroupQuotas(cand, time.Now())
	if len(issues) > 0 {
		return fmt.Errorf("%s", strings.Join(issues, "; "))
	}
	return nil
}

// sortedStrings returns a sorted copy.
func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
