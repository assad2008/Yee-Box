package policy

import (
	"net/netip"
	"sync"
	"time"

	"yeebox/server/internal/protocol"
)

// RuleDecision is the node-side authorization outcome for a device rule.
type RuleDecision struct {
	Allowed bool
	Code    string // PORT_DENIED / ACL_DENIED when !Allowed
	Reason  string
	Entry   *Entry
}

// Engine is an immutable runtime view of a policy snapshot used by the data
// plane admission paths. All methods are safe for concurrent use.
type Engine struct {
	outcomes      *sync.Map
	policy        *Policy
	devices       map[string]*Device
	groups        map[string]*Group
	entriesByKey  map[string]*Entry
	entriesByPort map[int]*Entry
	entriesByID   map[string]*Entry
}

// NewEngine builds an immutable engine view for p.
func NewEngine(p *Policy) *Engine {
	e := &Engine{
		devices:       map[string]*Device{},
		groups:        map[string]*Group{},
		entriesByKey:  map[string]*Entry{},
		entriesByPort: map[int]*Entry{},
		entriesByID:   map[string]*Entry{},
	}
	if p == nil {
		e.policy = &Policy{}
		return e
	}
	e.policy = p.Clone()
	for i := range e.policy.Devices {
		d := &e.policy.Devices[i]
		e.devices[d.ID] = d
	}
	for i := range e.policy.Groups {
		g := &e.policy.Groups[i]
		e.groups[g.ID] = g
	}
	for i := range e.policy.Entries {
		en := &e.policy.Entries[i]
		e.entriesByKey[en.DeviceID+"\x00"+en.RuleID] = en
		e.entriesByPort[en.RemotePort] = en
		e.entriesByID[en.ID] = en
	}
	return e
}

// Policy returns a deep copy of the engine's policy snapshot.
func (e *Engine) Policy() *Policy { return e.policy.Clone() }

// DeviceRegisteredOnly reports whether a device only accepts registered entries.
func (e *Engine) DeviceRegisteredOnly(deviceID string) bool {
	d := e.devices[deviceID]
	return d != nil && d.RegisteredOnly
}

// Device returns a copy of the device from the snapshot.
func (e *Engine) Device(deviceID string) (Device, bool) {
	d := e.devices[deviceID]
	if d == nil {
		return Device{}, false
	}
	return *d, true
}

// EntryFor returns the entry bound to a device rule, if any.
func (e *Engine) EntryFor(deviceID, ruleID string) *Entry {
	en := e.entriesByKey[deviceID+"\x00"+ruleID]
	if en == nil {
		return nil
	}
	cp := *en
	return &cp
}

// EntryByID returns a copy of an entry.
func (e *Engine) EntryByID(id string) (Entry, bool) {
	en := e.entriesByID[id]
	if en == nil {
		return Entry{}, false
	}
	return *en, true
}

// AuthorizeRule evaluates node-side entry authorization before binding a rule.
// Identity/port mismatches are reported as PORT_DENIED (existing protocol
// code) with a more specific detail reason for the console.
func (e *Engine) AuthorizeRule(deviceID, ruleID string, port int, now time.Time) RuleDecision {
	d := e.devices[deviceID]
	if d == nil {
		return RuleDecision{Code: "PORT_DENIED", Reason: "device_unknown"}
	}
	if other, occupied := e.entriesByPort[port]; occupied && (other.DeviceID != deviceID || other.RuleID != ruleID) {
		return RuleDecision{Code: "PORT_DENIED", Reason: "port_reserved_by_entry"}
	}
	key := deviceID + "\x00" + ruleID
	entry := e.entriesByKey[key]
	if entry == nil {
		if d.RegisteredOnly {
			return RuleDecision{Code: "PORT_DENIED", Reason: "entry_not_registered"}
		}
		return RuleDecision{Allowed: true, Reason: "legacy_device_unregistered_allowed"}
	}
	cp := *entry
	if entry.RemotePort != port {
		return RuleDecision{Code: "PORT_DENIED", Reason: "entry_port_mismatch", Entry: &cp}
	}
	if entry.ExpiresAt != "" {
		if t, err := ParseTime(entry.ExpiresAt); err == nil && !t.IsZero() && !now.Before(t) {
			return RuleDecision{Code: "PORT_DENIED", Reason: "entry_expired", Entry: &cp}
		}
	}
	return RuleDecision{Allowed: true, Reason: "entry_registered", Entry: &cp}
}

// AuthorizeDomainRule checks node-side device authorization for a domain-mode
// rule. Domain rules do not reserve ports or require entries.
func (e *Engine) AuthorizeDomainRule(deviceID, ruleID string, now time.Time) RuleDecision {
	d := e.devices[deviceID]
	if d == nil {
		return RuleDecision{Code: "DOMAIN_INVALID", Reason: "device_unknown"}
	}
	if !d.IsDomain() {
		return RuleDecision{Code: "DOMAIN_INVALID", Reason: "device_not_domain_mode"}
	}
	if !d.Enabled {
		return RuleDecision{Code: "DOMAIN_ALLOC_FAILED", Reason: "device_disabled"}
	}
	if d.ExpiresAt != "" {
		if t, err := ParseTime(d.ExpiresAt); err == nil && !t.IsZero() && !now.Before(t) {
			return RuleDecision{Code: "DOMAIN_ALLOC_FAILED", Reason: "device_expired"}
		}
	}
	return RuleDecision{Allowed: true, Reason: "domain_device"}
}

// CheckDomainAdmission is the runtime admission check for a domain-mode rule.
// It keeps device disabled/expiry, maintenance, rule pause and quota checks
// while deliberately ignoring visitor IP/CIDR source restrictions.
func (e *Engine) CheckDomainAdmission(deviceID, ruleID string, paused bool, now time.Time) (bool, string) {
	d := e.devices[deviceID]
	if d == nil || !d.Enabled || !d.IsDomain() {
		return false, "DEVICE_UNAVAILABLE"
	}
	if d.ExpiresAt != "" {
		if t, err := ParseTime(d.ExpiresAt); err == nil && !t.IsZero() && !now.Before(t) {
			return false, "DEVICE_EXPIRED"
		}
	}
	if paused {
		return false, "RULE_PAUSED"
	}
	if active, _ := e.activeMaintenance(deviceID, "", now); active {
		return false, "MAINTENANCE"
	}
	return true, ""
}

// EntryAllowedSources returns the entry's configured source whitelist (empty
// means the rule/device sources apply unchanged).
func (e *Engine) EntryAllowedSources(deviceID, ruleID string) []string {
	en := e.entriesByKey[deviceID+"\x00"+ruleID]
	if en == nil {
		return nil
	}
	return append([]string(nil), en.AllowedSources...)
}

func prefixContains(cidrs []string, ip netip.Addr) bool {
	for _, s := range cidrs {
		p, ok := protocol.ParseIPv4Prefix(s)
		if ok && p.Contains(ip) {
			return true
		}
	}
	return false
}

// ActiveMaintenance returns whether any maintenance window currently covers the
// rule/entry/device. Callers may inspect Drain/TimeoutPolicy via the policy.
func (e *Engine) activeMaintenance(deviceID, entryID string, now time.Time) (bool, *Maintenance) {
	var d *Device
	if deviceID != "" {
		d = e.devices[deviceID]
	}
	for i := range e.policy.Maintenance {
		w := e.policy.Maintenance[i]
		st, err1 := ParseTime(w.StartsAt)
		en, err2 := ParseTime(w.EndsAt)
		if err1 != nil || err2 != nil || now.Before(st) || (!now.Before(en) && !e.waiting(w)) {
			continue
		}
		match := false
		switch w.Scope {
		case "node":
			match = true
		case "group":
			match = d != nil && d.GroupID == w.Target
		case "device":
			match = d != nil && d.ID == w.Target
		case "entry":
			match = entryID != "" && entryID == w.Target
		}
		if match {
			return true, &w
		}
	}
	return false, nil
}

// ActiveBlocks returns blocks currently matching the scope target and IP.
func (e *Engine) blocked(deviceID, entryID string, ip netip.Addr, now time.Time) bool {
	for i := range e.policy.Blocks {
		b := &e.policy.Blocks[i]
		if !b.Permanent {
			t, err := ParseTime(b.ExpiresAt)
			if err != nil || t.IsZero() || !now.Before(t) {
				continue
			}
		}
		match := false
		switch b.Scope {
		case "node":
			match = true
		case "device":
			match = deviceID != "" && b.Target == deviceID
		case "entry":
			match = entryID != "" && b.Target == entryID
		}
		if !match {
			continue
		}
		p, ok := protocol.ParseIPv4Prefix(b.CIDR)
		if ok && p.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckAdmission is the dynamic admission check applied before queueing, when
// draining the queue, and before pairing completes. It returns a protocol-valid
// deny code and false when the connection must not proceed.
func (e *Engine) CheckAdmission(deviceID, ruleID string, port int, ip netip.Addr, now time.Time) (bool, string) {
	if !ip.Is4() || ip.Is4In6() {
		return false, "ACL_DENIED"
	}
	d := e.devices[deviceID]
	if d == nil || !d.Enabled {
		return false, "DEVICE_UNAVAILABLE"
	}
	if d.ExpiresAt != "" {
		if t, err := ParseTime(d.ExpiresAt); err == nil && !t.IsZero() && !now.Before(t) {
			return false, "DEVICE_EXPIRED"
		}
	}
	entry := e.entriesByKey[deviceID+"\x00"+ruleID]
	if entry != nil {
		if entry.RemotePort != port {
			return false, "PORT_DENIED"
		}
		if entry.Paused {
			return false, "ENTRY_PAUSED"
		}
		if entry.ExpiresAt != "" {
			if t, err := ParseTime(entry.ExpiresAt); err == nil && !t.IsZero() && !now.Before(t) {
				return false, "ENTRY_EXPIRED"
			}
		}
	}
	// Blocks take precedence over any allow list.
	entryID := ""
	if entry != nil {
		entryID = entry.ID
	}
	if e.blocked(deviceID, entryID, ip, now) {
		return false, "BLOCKED"
	}
	if active, _ := e.activeMaintenance(deviceID, entryID, now); active {
		return false, "MAINTENANCE"
	}
	// Entry whitelist further narrows rule/device sources and applies live even
	// if an entry changed without re-syncing the rule.
	if entry != nil && len(entry.AllowedSources) > 0 && !prefixContains(entry.AllowedSources, ip) {
		return false, "ACL_DENIED"
	}
	return true, ""
}

// ActiveMaintenance reports whether a maintenance window is active now for a
// policy scope/target pair (used by overview and diagnostics).
func (e *Engine) ActiveMaintenanceNow(scope, target string, now time.Time) bool {
	for i := range e.policy.Maintenance {
		w := e.policy.Maintenance[i]
		st, err1 := ParseTime(w.StartsAt)
		en, err2 := ParseTime(w.EndsAt)
		if err1 != nil || err2 != nil || now.Before(st) || (!now.Before(en) && !e.waiting(w)) {
			continue
		}
		if w.Scope == scope && (scope == "node" || w.Target == target) {
			return true
		}
	}
	return false
}

// MaintenanceFor returns active maintenance windows matching device/entry.
func (e *Engine) MaintenanceFor(deviceID, entryID string, now time.Time) []Maintenance {
	out := []Maintenance{}
	var d *Device
	if deviceID != "" {
		d = e.devices[deviceID]
	}
	for i := range e.policy.Maintenance {
		w := e.policy.Maintenance[i]
		st, err1 := ParseTime(w.StartsAt)
		en, err2 := ParseTime(w.EndsAt)
		if err1 != nil || err2 != nil || now.Before(st) || (!now.Before(en) && !e.waiting(w)) {
			continue
		}
		match := false
		switch w.Scope {
		case "node":
			match = true
		case "group":
			match = d != nil && d.GroupID == w.Target
		case "device":
			match = d != nil && d.ID == w.Target
		case "entry":
			match = entryID != "" && entryID == w.Target
		}
		if match {
			out = append(out, w)
		}
	}
	return out
}
func (w Maintenance) key() string { return w.ID + "|" + w.EndsAt + "|" + w.CreatedAt }

// Keep the gate closed until the scheduler commits its timeout decision.
func (e *Engine) waiting(w Maintenance) bool {
	if e.outcomes == nil || !w.Drain {
		return false
	}
	result, _ := e.outcomes.Load(w.key())
	return result == nil || result == "held"
}
