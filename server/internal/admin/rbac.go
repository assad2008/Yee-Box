package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"yeebox/server/internal/policy"
)

const (
	RoleSystemAdmin = "system_admin"
	RoleDeviceAdmin = "device_admin"
	RoleOperator    = "operator"
	RoleViewer      = "viewer"
	RoleAuditor     = "auditor"
)

// allRoles describes the permission matrix for the capabilities endpoint.
func allRoles() []map[string]any {
	return []map[string]any{
		{"id": RoleSystemAdmin, "name": "系统管理员", "description": "全局管理、节点策略、证书、备份恢复、账户与审计"},
		{"id": RoleDeviceAdmin, "name": "设备管理员", "description": "在授权设备组内管理设备、凭据、入口与模板"},
		{"id": RoleOperator, "name": "运维员", "description": "范围内暂停接入、断开会话、确认告警、维护和报表"},
		{"id": RoleViewer, "name": "观察员", "description": "范围内只读查看运行状态、流量和事件"},
		{"id": RoleAuditor, "name": "审计员", "description": "范围内只读查看审计与变更记录并导出合规报表"},
	}
}

func isSystemAdmin(acc Account) bool { return acc.Role == RoleSystemAdmin }

// groupScope returns the account's permitted group ids. global is true only
// for system administrators.
func groupScope(acc Account) (set map[string]bool, global bool) {
	if isSystemAdmin(acc) {
		return nil, true
	}
	set = make(map[string]bool, len(acc.Groups))
	for _, g := range acc.Groups {
		set[g] = true
	}
	return set, false
}

func inGroupScope(acc Account, groupID string) bool {
	set, global := groupScope(acc)
	if global {
		return true
	}
	// Ungrouped resources ("") are only visible to global administrators.
	if groupID == "" {
		return false
	}
	return set[groupID]
}

func canRead(acc Account) bool {
	switch acc.Role {
	case RoleSystemAdmin, RoleDeviceAdmin, RoleOperator, RoleViewer, RoleAuditor:
		return true
	}
	return false
}

func canManageDevices(acc Account) bool {
	return acc.Role == RoleSystemAdmin || acc.Role == RoleDeviceAdmin
}

func canOperate(acc Account) bool {
	return acc.Role == RoleSystemAdmin || acc.Role == RoleDeviceAdmin || acc.Role == RoleOperator
}

func canManageTemplates(acc Account, groupID string) bool {
	if isSystemAdmin(acc) {
		return true
	}
	return acc.Role == RoleDeviceAdmin && inGroupScope(acc, groupID)
}

func canManageMaintenance(acc Account) bool { return canOperate(acc) }

func canManageAlerts(acc Account) bool { return canOperate(acc) }

func canExport(acc Account) bool {
	switch acc.Role {
	case RoleSystemAdmin, RoleDeviceAdmin, RoleOperator, RoleAuditor:
		return true
	}
	return false
}

func canApprove(acc Account) bool {
	return acc.Role == RoleSystemAdmin || acc.Role == RoleDeviceAdmin
}

func canViewAudit(acc Account) bool {
	switch acc.Role {
	case RoleSystemAdmin, RoleDeviceAdmin, RoleOperator, RoleAuditor:
		return true
	}
	return false
}

func canModerateBlocks(acc Account) bool { return canOperate(acc) }

func canManageAccounts(acc Account) bool { return isSystemAdmin(acc) }

func canManageNode(acc Account) bool { return isSystemAdmin(acc) }

// withAuth writes a 403 and returns nil when acc lacks a capability. It does
// not reveal whether an out-of-scope object exists.
func (s *Server) requireCap(w http.ResponseWriter, r *http.Request, allowed bool, code, message string) bool {
	if allowed {
		return true
	}
	s.writeError(w, r, http.StatusForbidden, code, message, "", "")
	return false
}

// requireReauth enforces the 5-minute recent re-authentication requirement.
func (s *Server) requireReauth(w http.ResponseWriter, r *http.Request, ac *AuthContext) bool {
	if s.sessions.ReauthValid(ac.Session) {
		return true
	}
	s.writeError(w, r, http.StatusForbidden, "REAUTH_REQUIRED", "this sensitive operation requires recent re-authentication", "", "verify your password again within 5 minutes")
	return false
}

// verifyPasswordLimited bounds concurrent PBKDF2 verification.
func (s *Server) verifyPasswordLimited(r *http.Request, encoded, pw string) bool {
	select {
	case s.verifySem <- struct{}{}:
		defer func() { <-s.verifySem }()
	case <-r.Context().Done():
		return false
	}
	return VerifyPassword(encoded, pw)
}

// ---- login rate limiter ----

type loginLimiter struct {
	mu     sync.Mutex
	now    func() time.Time
	events map[string][]time.Time
}

func newLoginLimiter(now func() time.Time) *loginLimiter {
	if now == nil {
		now = time.Now
	}
	return &loginLimiter{now: now, events: map[string][]time.Time{}}
}

func (l *loginLimiter) pruneLocked(key string, now time.Time, window time.Duration) []time.Time {
	ev := l.events[key]
	cut := now.Add(-window)
	i := 0
	for i < len(ev) && !ev[i].After(cut) {
		i++
	}
	ev = ev[i:]
	if len(ev) == 0 {
		delete(l.events, key)
	} else {
		l.events[key] = ev
	}
	return ev
}

func (l *loginLimiter) Add(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.events[key] = append(l.events[key], now)
	if len(l.events[key]) > 1000 {
		l.events[key] = l.events[key][len(l.events[key])-1000:]
	}
}

func (l *loginLimiter) Reset(key string) {
	l.mu.Lock()
	delete(l.events, key)
	l.mu.Unlock()
}

// Blocked returns (blocked, retryAfter) when count >= max in window.
func (l *loginLimiter) Blocked(key string, max int, window time.Duration) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	ev := l.pruneLocked(key, now, window)
	if len(ev) < max {
		return false, 0
	}
	// Retry after the oldest counted event leaves the window.
	retry := ev[len(ev)-max].Add(window).Sub(now)
	if retry < time.Second {
		retry = time.Second
	}
	return true, retry
}

func safeInt(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func scopeDevices(acc Account, p *policy.Policy) []policy.Device {
	out := make([]policy.Device, 0, len(p.Devices))
	for _, d := range p.Devices {
		if inGroupScope(acc, d.GroupID) {
			out = append(out, d)
		}
	}
	return out
}

func deviceVisible(acc Account, p *policy.Policy, deviceID string) (*policy.Device, bool) {
	d := p.DeviceByID(deviceID)
	if d == nil || !inGroupScope(acc, d.GroupID) {
		return nil, false
	}
	return d, true
}

func entryVisible(acc Account, p *policy.Policy, e *policy.Entry) bool {
	if e == nil {
		return false
	}
	d := p.DeviceByID(e.DeviceID)
	if d == nil {
		return false
	}
	return inGroupScope(acc, d.GroupID)
}
