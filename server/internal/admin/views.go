package admin

import (
	"encoding/base64"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"yeebox/server/internal/audit"
	"yeebox/server/internal/config"
	"yeebox/server/internal/device"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
)

func encodeCursor(offset int) string {
	if offset <= 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte("o:" + strconv.Itoa(offset)))
}

func decodeCursor(cur string) int {
	if cur == "" {
		return 0
	}
	b, err := base64.RawURLEncoding.DecodeString(cur)
	if err != nil {
		return 0
	}
	s := string(b)
	if !strings.HasPrefix(s, "o:") {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(s, "o:"))
	if n < 0 {
		return 0
	}
	return n
}

func limitParam(r *http.Request) int {
	n := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if x, err := strconv.Atoi(v); err == nil && x > 0 {
			n = x
		}
	}
	if n > 100 {
		n = 100
	}
	return n
}

func paginateSlice[T any](items []T, r *http.Request) (page []T, next string, total, offset int) {
	limit := limitParam(r)
	offset = decodeCursor(r.URL.Query().Get("cursor"))
	total = len(items)
	if offset >= total {
		return []T{}, "", total, offset
	}
	end := offset + limit
	if end > total {
		end = total
	}
	if end < total {
		next = encodeCursor(end)
	}
	return items[offset:end], next, total, offset
}

func maskIPString(s string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "—"
	}
	if addr.Is4() {
		b := addr.As4()
		return strconv.Itoa(int(b[0])) + "." + strconv.Itoa(int(b[1])) + "." + strconv.Itoa(int(b[2])) + ".x"
	}
	return "—"
}

// authorizeRevealIP checks the optional full-IP view authorization. It
// requires an explicit purpose and audits the sensitive access.
func (s *Server) authorizeRevealIP(ac *AuthContext, r *http.Request, target string) bool {
	if r.URL.Query().Get("reveal") != "full" {
		return false
	}
	purpose := strings.TrimSpace(r.URL.Query().Get("purpose"))
	if purpose == "" || len(purpose) > 200 {
		return false
	}
	if !(isSystemAdmin(ac.Account) || ac.Account.Role == RoleDeviceAdmin) {
		return false
	}
	_, _ = s.audit.Append(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "sensitive.ip_view",
		Target: target, Reason: purpose, Result: "success", RequestID: requestIDFrom(r),
	})
	return true
}

func peerForView(ac *AuthContext, r *http.Request, ip, target string, s *Server) string {
	if ip == "" {
		return ""
	}
	if s.authorizeRevealIP(ac, r, target) {
		return ip
	}
	return maskIPString(ip)
}

func authStatusOf(d *policy.Device, now time.Time) string {
	if !d.Enabled {
		return "disabled"
	}
	if d.ExpiresAt != "" {
		if t, err := policy.ParseTime(d.ExpiresAt); err == nil && !t.IsZero() {
			if !now.Before(t) {
				return "expired"
			}
			if t.Sub(now) <= 30*24*time.Hour {
				return "expiring"
			}
		}
	}
	return "valid"
}

func controlStateOf(d *policy.Device, ctrl *controlView, now time.Time) string {
	if !d.Enabled {
		return "disabled"
	}
	if authStatusOf(d, now) == "expired" {
		return "expired"
	}
	if ctrl != nil {
		if ctrl.Paused {
			return "heartbeat_paused"
		}
		return "online"
	}
	return "offline"
}

func deviceControlState(d *policy.Device, ctrl *controlView, bound bool, now time.Time) string {
	cs := controlStateOf(d, ctrl, now)
	if d.IsDomain() && cs == "offline" && !bound {
		return "pending_binding"
	}
	return cs
}

type controlView struct {
	ControlID string            `json:"-"`
	TokenHash string            `json:"-"`
	PeerIP    string            `json:"peerIp,omitempty"`
	Firmware  string            `json:"firmware,omitempty"`
	Capacity  protocol.Capacity `json:"capacity,omitempty"`
	Limits    protocol.Limits   `json:"limits,omitempty"`
	CreatedAt time.Time         `json:"createdAt"`
	LastPing  time.Time         `json:"lastHeartbeat"`
	Paused    bool              `json:"paused"`
	Active    bool              `json:"active"`
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// buildControlViews returns live control info keyed by device without exposing
// control identifiers or credential digests.
func (s *Server) buildControlViews() map[string]*controlView {
	out := map[string]*controlView{}
	if s.app == nil {
		return out
	}
	for _, c := range s.app.ControlSnapshots() {
		if !c.Active {
			continue
		}
		out[c.DeviceID] = &controlView{
			ControlID: c.ControlID, TokenHash: c.TokenHash, PeerIP: c.PeerIP,
			Firmware: c.Firmware, Capacity: c.Capacity, Limits: c.Limits,
			CreatedAt: c.CreatedAt, LastPing: c.LastPing, Paused: c.Paused, Active: c.Active,
		}
	}
	return out
}

func (s *Server) buildRuleViews() map[string]ruleView {
	out := map[string]ruleView{}
	if s.app == nil {
		return out
	}
	for _, r := range s.app.RulesSnapshot() {
		out[r.DeviceID+"\x00"+r.RuleID] = ruleView{Code: r.Code, BoundPort: r.BoundPort, Started: r.ListenerStarted, RemotePort: r.RemotePort}
	}
	return out
}

func (s *Server) visibleDevices(acc Account, p *policy.Policy) []policy.Device {
	return scopeDevices(acc, p)
}

func (s *Server) visibleEntries(acc Account, p *policy.Policy) []policy.Entry {
	out := []policy.Entry{}
	for i := range p.Entries {
		e := &p.Entries[i]
		if entryVisible(acc, p, e) {
			out = append(out, *e)
		}
	}
	return out
}

func lastEventOf(history []device.HistoryEvent, kinds ...string) *device.HistoryEvent {
	for i := len(history) - 1; i >= 0; i-- {
		for _, k := range kinds {
			if history[i].Kind == k {
				ev := history[i]
				return &ev
			}
		}
	}
	return nil
}

func deviceLastFirmware(history []device.HistoryEvent, ctrl *controlView) string {
	if ctrl != nil && ctrl.Firmware != "" {
		return ctrl.Firmware
	}
	if ev := lastEventOf(history, "auth_ok"); ev != nil {
		return ev.Firmware
	}
	return ""
}

func deviceSlotUsage(d *policy.Device, ctrl *controlView) []map[string]any {
	out := make([]map[string]any, 0, len(d.TokenSlots))
	known := ctrl != nil
	for _, sl := range d.TokenSlots {
		m := map[string]any{
			"id": sl.ID, "label": sl.Label, "addedAt": sl.AddedAt,
			"usageKnown": known,
		}
		if known {
			m["inUse"] = ctrl.TokenHash == sl.Hash
		}
		out = append(out, m)
	}
	return out
}

func negotiatedLimitsFor(s *Server, devID string, ctrl *controlView) any {
	if ctrl == nil || s.app == nil {
		return nil
	}
	cfg := s.app.CurrentConfig()
	if cfg == nil {
		return nil
	}
	cd, ok := cfg.Device(devID)
	if !ok {
		return nil
	}
	lim := device.NegotiateLimits(cfg, cd, ctrl.Capacity)
	return lim
}

func maskChannelList(chs []string) []string {
	if chs == nil {
		return []string{}
	}
	return append([]string(nil), chs...)
}

func configBudget(cfg *config.Config, p *policy.Policy) int {
	sumRules := 0
	for i := range p.Devices {
		sumRules += p.Devices[i].MaxRules
	}
	return config.DescriptorBudget(len(p.Devices), sumRules, p.Node.MaxSessions, p.Node.MaxQueued)
}
