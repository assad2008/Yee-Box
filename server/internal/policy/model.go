// Package policy implements the managed YeeBox business policy: model,
// validation, compilation into the native relay config, the runtime admission
// engine, and atomic versioned persistence.
package policy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"yeebox/server/internal/config"
	"yeebox/server/internal/protocol"
)

const (
	DefaultMaxSessions = 64
	DefaultMaxPending  = 16
	DefaultMaxQueued   = 32
	DefaultQueueMs     = 1500
)

// RetentionSettings controls history/backup retention (section 9.3).
type RetentionSettings struct {
	EventsDays        int `json:"eventsDays"`
	ConnectionsDays   int `json:"connectionsDays"`
	TrafficMinuteDays int `json:"trafficMinuteDays"`
	TrafficHourDays   int `json:"trafficHourDays"`
	TrafficDayDays    int `json:"trafficDayDays"`
	AuditDays         int `json:"auditDays"`
	PolicyVersions    int `json:"policyVersions"`
	DailyBackups      int `json:"dailyBackups"`
}

// DefaultRetention returns the section 9.3 defaults.
func DefaultRetention() RetentionSettings {
	return RetentionSettings{
		EventsDays: 30, ConnectionsDays: 30, TrafficMinuteDays: 7,
		TrafficHourDays: 90, TrafficDayDays: 365, AuditDays: 180,
		PolicyVersions: 30, DailyBackups: 14,
	}
}

// NodeSettings are managed node policy values constrained by host hard caps.
type NodeSettings struct {
	DisplayName          string            `json:"displayName"`
	Environment          string            `json:"environment"`
	Owner                string            `json:"owner"`
	Domain               string            `json:"domain"`
	Timezone             string            `json:"timezone"`
	MaxSessions          int               `json:"maxSessions"`
	MaxPending           int               `json:"maxPending"`
	MaxQueued            int               `json:"maxQueued"`
	QueueTimeoutMs       int               `json:"queueTimeoutMs"`
	ReservedPorts        []int             `json:"reservedPorts"`
	Retention            RetentionSettings `json:"retention"`
	TwoPersonApproval    bool              `json:"twoPersonApproval"`
	UsageAlertDailyGiB   int               `json:"usageAlertDailyGiB"`
	UsageAlertMonthlyGiB int               `json:"usageAlertMonthlyGiB"`
}

// TokenSlot is one device credential hash slot (1..2 per device, 0 allowed
// for an unregistered draft). Raw tokens are never stored.
type TokenSlot struct {
	ID      string `json:"id"`
	Hash    string `json:"hash"`
	Label   string `json:"label,omitempty"`
	AddedAt string `json:"addedAt,omitempty"`
}

const (
	DeviceModeLegacy    = "legacy"
	DeviceModeDomain    = "domain"
	DefaultDomainSuffix = "link.pubapp.dev"
)

// Device is one managed device authorization.
type Device struct {
	InternalID     string      `json:"internalId"`
	ID             string      `json:"id"`
	Mode           string      `json:"mode,omitempty"`
	DisplayName    string      `json:"displayName"`
	GroupID        string      `json:"groupId"`
	Owner          string      `json:"owner,omitempty"`
	Tags           []string    `json:"tags"`
	Purpose        string      `json:"purpose"`
	Enabled        bool        `json:"enabled"`
	ExpiresAt      string      `json:"expiresAt,omitempty"`
	RegisteredOnly bool        `json:"registeredOnly"`
	TokenSlots     []TokenSlot `json:"tokenSlots"`
	PortRanges     [][2]int    `json:"portRanges"`
	SourceCidrs    []string    `json:"sourceCidrs"`
	MaxRules       int         `json:"maxRules"`
	MaxSessions    int         `json:"maxSessions"`
	MaxPending     int         `json:"maxPending"`
	MaxQueued      int         `json:"maxQueued"`
	BandwidthKbps  int         `json:"bandwidthKbps"`
	CreatedAt      string      `json:"createdAt,omitempty"`
	UpdatedAt      string      `json:"updatedAt,omitempty"`
	RetiredAt      string      `json:"retiredAt,omitempty"`
}

// Group is a permission/resource group. Device admins are scoped to groups.
type Group struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Description        string   `json:"description"`
	PortPoolIDs        []string `json:"portPoolIds"`
	AllowedSourceCidrs []string `json:"allowedSourceCidrs"`
	MaxDevices         int      `json:"maxDevices"`
	MaxRulesTotal      int      `json:"maxRulesTotal"`
	MaxSessionsTotal   int      `json:"maxSessionsTotal"`
	Owner              string   `json:"owner"`
	CreatedAt          string   `json:"createdAt,omitempty"`
	UpdatedAt          string   `json:"updatedAt,omitempty"`
}

// PortPool is a named range of allocatable ports.
type PortPool struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Purpose string   `json:"purpose"`
	GroupID string   `json:"groupId,omitempty"`
	Ranges  [][2]int `json:"ranges"`
}

// Template is a reusable authorization template referenced on application.
type Template struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	GroupID       string   `json:"groupId,omitempty"`
	PortPoolID    string   `json:"portPoolId,omitempty"`
	SourceCidrs   []string `json:"sourceCidrs"`
	MaxRules      int      `json:"maxRules"`
	MaxSessions   int      `json:"maxSessions"`
	MaxPending    int      `json:"maxPending"`
	MaxQueued     int      `json:"maxQueued"`
	BandwidthKbps int      `json:"bandwidthKbps"`
	ValidityDays  int      `json:"validityDays"`
	Version       int      `json:"version"`
	CreatedAt     string   `json:"createdAt,omitempty"`
	UpdatedAt     string   `json:"updatedAt,omitempty"`
}

// Entry is a public entry reservation binding a device and rule to a port.
type Entry struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	Owner                  string   `json:"owner"`
	DeviceID               string   `json:"deviceId"`
	RuleID                 string   `json:"ruleId"`
	RemotePort             int      `json:"remotePort"`
	AllowedSources         []string `json:"allowedSources"`
	SessionCap             int      `json:"sessionCap"`
	BandwidthCap           int      `json:"bandwidthCapKbps"`
	ExpectedMaxSessions    int      `json:"expectedMaxSessions"`
	ExpectedIdleTimeoutSec int      `json:"expectedIdleTimeoutSec"`
	ExpectedBandwidthKbps  int      `json:"expectedBandwidthKbps"`
	ExpiresAt              string   `json:"expiresAt,omitempty"`
	Paused                 bool     `json:"paused"`
	Notes                  string   `json:"notes"`
	CreatedAt              string   `json:"createdAt,omitempty"`
	UpdatedAt              string   `json:"updatedAt,omitempty"`
}

// AccessSet is a named reusable source CIDR collection.
type AccessSet struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	CIDRs       []string `json:"cidrs"`
	CreatedAt   string   `json:"createdAt,omitempty"`
	UpdatedAt   string   `json:"updatedAt,omitempty"`
}

// Block is a temporary or permanent source block.
type Block struct {
	ID            string `json:"id"`
	Scope         string `json:"scope"` // node | device | entry
	Target        string `json:"target,omitempty"`
	CIDR          string `json:"cidr"`
	Permanent     bool   `json:"permanent"`
	ExpiresAt     string `json:"expiresAt,omitempty"`
	Reason        string `json:"reason"`
	CreatedBy     string `json:"createdBy,omitempty"`
	CreatedAt     string `json:"createdAt,omitempty"`
	CloseExisting bool   `json:"closeExisting"`
}

// Maintenance is a scheduled maintenance window.
type Maintenance struct {
	ID            string `json:"id"`
	Scope         string `json:"scope"` // node | group | device | entry
	Target        string `json:"target,omitempty"`
	StartsAt      string `json:"startsAt"`
	EndsAt        string `json:"endsAt"`
	Timezone      string `json:"timezone"`
	Reason        string `json:"reason"`
	Owner         string `json:"owner"`
	Drain         bool   `json:"drain"`
	TimeoutPolicy string `json:"timeoutPolicy"` // continue_paused | force_close
	SilenceAlerts bool   `json:"silenceAlerts"`
	CreatedBy     string `json:"createdBy,omitempty"`
	CreatedAt     string `json:"createdAt,omitempty"`
}

// AlertRule is an editable monitoring rule.
type AlertRule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Metric      string   `json:"metric"`
	Enabled     bool     `json:"enabled"`
	Severity    string   `json:"severity"`
	Scope       string   `json:"scope"`
	Target      string   `json:"target,omitempty"`
	Threshold   float64  `json:"threshold"`
	DurationSec int      `json:"durationSec"`
	RecoverySec int      `json:"recoverySec"`
	Channels    []string `json:"channels"`
	Owner       string   `json:"owner"`
	UpdatedAt   string   `json:"updatedAt,omitempty"`
}

// NotificationSubscription binds an account to notification channels.
type NotificationSubscription struct {
	AccountID   string   `json:"accountId"`
	Channels    []string `json:"channels"`
	MinSeverity string   `json:"minSeverity"`
	Enabled     bool     `json:"enabled"`
}

// NotificationSettings configures notification routing (channel targets live
// in the protected admin config).
type NotificationSettings struct {
	Enabled        bool                       `json:"enabled"`
	Channels       []string                   `json:"channels"`
	Subscriptions  []NotificationSubscription `json:"subscriptions"`
	DedupWindowSec int                        `json:"dedupWindowSec"`
}

// Policy is the complete managed business policy document.
type Policy struct {
	Version       int                  `json:"version"`
	UpdatedAt     string               `json:"updatedAt,omitempty"`
	Node          NodeSettings         `json:"node"`
	Devices       []Device             `json:"devices"`
	Groups        []Group              `json:"groups"`
	PortPools     []PortPool           `json:"portPools"`
	Templates     []Template           `json:"templates"`
	Entries       []Entry              `json:"entries"`
	AccessSets    []AccessSet          `json:"accessSets"`
	Blocks        []Block              `json:"blocks"`
	Maintenance   []Maintenance        `json:"maintenance"`
	AlertRules    []AlertRule          `json:"alertRules"`
	Notifications NotificationSettings `json:"notifications"`
}

// NewID returns a random lowercase hex identifier with the given byte length.
func NewID(prefix string, nbytes int) string {
	b := make([]byte, nbytes)
	if _, err := rand.Read(b); err != nil {
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(now >> (8 * (i % 8)))
		}
	}
	return prefix + hex.EncodeToString(b)
}

// NewBusinessID returns a protocol-valid short identifier with prefix.
func NewBusinessID(prefix string) string {
	id := prefix + "-" + NewID("", 4)
	if len(id) > 32 {
		id = id[:32]
	}
	return id
}

// NewDefaultAlertRules returns the section 6.2 default rules.
func NewDefaultAlertRules() []AlertRule {
	now := time.Now().UTC().Format(time.RFC3339)
	return []AlertRule{
		{ID: "device-offline", Name: "设备离线", Metric: "device_offline", Enabled: true, Severity: "critical", Scope: "node", Threshold: 1, DurationSec: 120, RecoverySec: 60, Channels: []string{"inapp"}, Owner: "ops", UpdatedAt: now},
		{ID: "heartbeat-paused", Name: "心跳暂停", Metric: "heartbeat_paused", Enabled: true, Severity: "warning", Scope: "node", Threshold: 1, DurationSec: 5, RecoverySec: 10, Channels: []string{"inapp"}, Owner: "ops", UpdatedAt: now},
		{ID: "entry-unavailable", Name: "入口不可用", Metric: "entry_unavailable", Enabled: true, Severity: "critical", Scope: "node", Threshold: 1, DurationSec: 120, RecoverySec: 60, Channels: []string{"inapp"}, Owner: "ops", UpdatedAt: now},
		{ID: "quota-resource", Name: "配额与资源", Metric: "resource_usage", Enabled: true, Severity: "warning", Scope: "node", Threshold: 85, DurationSec: 300, RecoverySec: 300, Channels: []string{"inapp"}, Owner: "ops", UpdatedAt: now},
		{ID: "pair-failure", Name: "配对失败", Metric: "pair_failure", Enabled: true, Severity: "warning", Scope: "node", Threshold: 10, DurationSec: 300, RecoverySec: 300, Channels: []string{"inapp"}, Owner: "ops", UpdatedAt: now},
		{ID: "expiry", Name: "到期提醒", Metric: "expiry", Enabled: true, Severity: "warning", Scope: "node", Threshold: 30, DurationSec: 0, RecoverySec: 0, Channels: []string{"inapp"}, Owner: "ops", UpdatedAt: now},
		{ID: "security-change", Name: "安全与变更", Metric: "security_event", Enabled: true, Severity: "critical", Scope: "node", Threshold: 1, DurationSec: 0, RecoverySec: 0, Channels: []string{"inapp"}, Owner: "ops", UpdatedAt: now},
		{ID: "usage-collect", Name: "用量与采集", Metric: "usage_collect", Enabled: true, Severity: "warning", Scope: "node", Threshold: 30, DurationSec: 30, RecoverySec: 60, Channels: []string{"inapp"}, Owner: "ops", UpdatedAt: now},
	}
}

// DefaultNode derives default managed node settings from the host config.
func DefaultNode(host *config.Config) NodeSettings {
	ms, mp, mq, qt := DefaultMaxSessions, DefaultMaxPending, DefaultMaxQueued, DefaultQueueMs
	if host != nil {
		ms, mp, mq, qt = host.MaxSessions, host.MaxPending, host.MaxQueued, host.QueueTimeoutMs
	}
	return NodeSettings{
		DisplayName: "YeeBox 节点", Environment: "生产", Owner: "ops",
		Domain:   DefaultDomainSuffix,
		Timezone: "UTC", MaxSessions: ms, MaxPending: mp, MaxQueued: mq, QueueTimeoutMs: qt,
		ReservedPorts: []int{}, Retention: DefaultRetention(),
	}
}

// NewInitial creates an empty policy seeded from the host config.
func NewInitial(host *config.Config) *Policy {
	return &Policy{
		Version: 0, UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Node:          DefaultNode(host),
		Devices:       []Device{},
		Groups:        []Group{},
		PortPools:     []PortPool{},
		Templates:     []Template{},
		Entries:       []Entry{},
		AccessSets:    []AccessSet{},
		Blocks:        []Block{},
		Maintenance:   []Maintenance{},
		AlertRules:    NewDefaultAlertRules(),
		Notifications: NotificationSettings{Enabled: true, Channels: []string{"inapp"}, Subscriptions: []NotificationSubscription{}, DedupWindowSec: 300},
	}
}

// FromHost projects inline configuration into a read-only policy view.
// Managed nodes are initialized separately using NewInitial.
func FromHost(host *config.Config) *Policy {
	p := NewInitial(host)
	now := time.Now().UTC().Format(time.RFC3339)
	for _, d := range host.Devices {
		slots := make([]TokenSlot, 0, len(d.TokenHashes))
		for i, h := range d.TokenHashes {
			slots = append(slots, TokenSlot{
				ID: fmt.Sprintf("slot-%d", i+1), Hash: h, Label: "inline", AddedAt: now,
			})
		}
		mode := d.Mode
		if mode == "" {
			mode = DeviceModeLegacy
		}
		p.Devices = append(p.Devices, Device{
			InternalID: NewID("dev_", 8), ID: d.ID, Mode: mode, DisplayName: d.ID, GroupID: "",
			Owner: "", Tags: []string{}, Purpose: "inline", Enabled: d.Enabled,
			RegisteredOnly: false, TokenSlots: slots,
			PortRanges: cloneRanges(d.PortRanges), SourceCidrs: append([]string(nil), d.SourceCidrs...),
			MaxRules: d.MaxRules, MaxSessions: d.MaxSessions, MaxPending: d.MaxPending,
			MaxQueued: d.MaxQueued, BandwidthKbps: d.BandwidthKbps,
			CreatedAt: now, UpdatedAt: now,
		})
	}
	return p
}

func cloneRanges(in [][2]int) [][2]int {
	out := make([][2]int, len(in))
	copy(out, in)
	return out
}

// Clone deep-copies a policy through its JSON representation.
func (p *Policy) Clone() *Policy {
	if p == nil {
		return nil
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil
	}
	var out Policy
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	normalizeSlices(&out)
	return &out
}

func normalizeSlices(p *Policy) {
	if p.Devices == nil {
		p.Devices = []Device{}
	}
	for i := range p.Devices {
		if p.Devices[i].Tags == nil {
			p.Devices[i].Tags = []string{}
		}
		if p.Devices[i].TokenSlots == nil {
			p.Devices[i].TokenSlots = []TokenSlot{}
		}
		if p.Devices[i].SourceCidrs == nil {
			p.Devices[i].SourceCidrs = []string{}
		}
		if p.Devices[i].PortRanges == nil {
			p.Devices[i].PortRanges = [][2]int{}
		}
	}
	if p.Groups == nil {
		p.Groups = []Group{}
	}
	for i := range p.Groups {
		if p.Groups[i].PortPoolIDs == nil {
			p.Groups[i].PortPoolIDs = []string{}
		}
		if p.Groups[i].AllowedSourceCidrs == nil {
			p.Groups[i].AllowedSourceCidrs = []string{}
		}
	}
	if p.PortPools == nil {
		p.PortPools = []PortPool{}
	}
	for i := range p.PortPools {
		if p.PortPools[i].Ranges == nil {
			p.PortPools[i].Ranges = [][2]int{}
		}
	}
	if p.Templates == nil {
		p.Templates = []Template{}
	}
	for i := range p.Templates {
		if p.Templates[i].SourceCidrs == nil {
			p.Templates[i].SourceCidrs = []string{}
		}
	}
	if p.Entries == nil {
		p.Entries = []Entry{}
	}
	for i := range p.Entries {
		if p.Entries[i].AllowedSources == nil {
			p.Entries[i].AllowedSources = []string{}
		}
	}
	if p.AccessSets == nil {
		p.AccessSets = []AccessSet{}
	}
	for i := range p.AccessSets {
		if p.AccessSets[i].CIDRs == nil {
			p.AccessSets[i].CIDRs = []string{}
		}
	}
	if p.Blocks == nil {
		p.Blocks = []Block{}
	}
	if p.Maintenance == nil {
		p.Maintenance = []Maintenance{}
	}
	if p.AlertRules == nil {
		p.AlertRules = []AlertRule{}
	}
	for i := range p.AlertRules {
		if p.AlertRules[i].Channels == nil {
			p.AlertRules[i].Channels = []string{}
		}
	}
	if p.Node.ReservedPorts == nil {
		p.Node.ReservedPorts = []int{}
	}
	if p.Notifications.Channels == nil {
		p.Notifications.Channels = []string{}
	}
	if p.Notifications.Subscriptions == nil {
		p.Notifications.Subscriptions = []NotificationSubscription{}
	}
	for i := range p.Notifications.Subscriptions {
		if p.Notifications.Subscriptions[i].Channels == nil {
			p.Notifications.Subscriptions[i].Channels = []string{}
		}
	}
}

// ParsePolicy strictly decodes a policy JSON document.
func ParsePolicy(data []byte, maxBytes int) (*Policy, error) {
	if maxBytes > 0 && len(data) > maxBytes {
		return nil, fmt.Errorf("policy document too large (%d bytes)", len(data))
	}
	var p Policy
	if err := protocol.DecodeStrict(data, &p); err != nil {
		return nil, fmt.Errorf("invalid policy JSON: %w", err)
	}
	normalizeSlices(&p)
	return &p, nil
}

// AuthorizedPort reports whether port is inside one of the device port ranges.
func (d *Device) AuthorizedPort(port int) bool {
	if d == nil {
		return false
	}
	for _, r := range d.PortRanges {
		if port >= r[0] && port <= r[1] {
			return true
		}
	}
	return false
}

// DeviceByID returns a pointer to the current device entry.
func (p *Policy) DeviceByID(id string) *Device {
	for i := range p.Devices {
		if p.Devices[i].ID == id {
			return &p.Devices[i]
		}
	}
	return nil
}

// DeviceByInternalID returns a pointer to the device with the stable x
// internal identity.
func (p *Policy) DeviceByInternalID(internalID string) *Device {
	for i := range p.Devices {
		if p.Devices[i].InternalID == internalID {
			return &p.Devices[i]
		}
	}
	return nil
}

// IsDomain reports whether the device uses domain-mode registration.
func (d *Device) IsDomain() bool { return d != nil && d.Mode == DeviceModeDomain }

// EntryByID returns a pointer to the current entry.
func (p *Policy) EntryByID(id string) *Entry {
	for i := range p.Entries {
		if p.Entries[i].ID == id {
			return &p.Entries[i]
		}
	}
	return nil
}

// GroupByID returns a pointer to a group.
func (p *Policy) GroupByID(id string) *Group {
	for i := range p.Groups {
		if p.Groups[i].ID == id {
			return &p.Groups[i]
		}
	}
	return nil
}

// PoolByID returns a pointer to a port pool.
func (p *Policy) PoolByID(id string) *PortPool {
	for i := range p.PortPools {
		if p.PortPools[i].ID == id {
			return &p.PortPools[i]
		}
	}
	return nil
}

// TemplateByID returns a pointer to a template.
func (p *Policy) TemplateByID(id string) *Template {
	for i := range p.Templates {
		if p.Templates[i].ID == id {
			return &p.Templates[i]
		}
	}
	return nil
}

// ParseTime parses an RFC3339 timestamp; empty returns zero time and nil.
func ParseTime(s string) (time.Time, error) {
	if strings.TrimSpace(s) == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid RFC3339 time %q", s)
	}
	return t.UTC(), nil
}

// FormatTime renders a UTC RFC3339 timestamp or empty string.
func FormatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// Validate performs semantic validation and compiles the candidate against the
// host configuration. It returns the first error with a field location.
func (p *Policy) Validate(host *config.Config) error {
	if p == nil {
		return fmt.Errorf("policy: nil")
	}
	if host == nil {
		return fmt.Errorf("policy: nil host config")
	}
	if p.Version < 0 {
		return fmt.Errorf("version: must be >= 0")
	}
	node := &p.Node
	if _, err := time.LoadLocation(node.Timezone); err != nil {
		return fmt.Errorf("node.timezone: unknown timezone %q", node.Timezone)
	}
	if node.Domain != "" {
		if len(node.Domain) > 253 || !protocol.ValidTLSServerName(node.Domain) || strings.Contains(node.Domain, "*") || !strings.Contains(node.Domain, ".") {
			return fmt.Errorf("node.domain: invalid domain suffix %q", node.Domain)
		}
		// Require a lowercase DNS name suffix, not an IPv4 literal.
		if _, isIP := protocol.ParseCanonicalIPv4(node.Domain); isIP {
			return fmt.Errorf("node.domain: must be a DNS name")
		}
		for _, lab := range strings.Split(node.Domain, ".") {
			if !protocol.ValidSubdomainLabel(lab) {
				return fmt.Errorf("node.domain: invalid label %q", lab)
			}
		}
	}
	for i, port := range node.ReservedPorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("node.reservedPorts[%d]: port %d out of range", i, port)
		}
		if host.ReservesPort(port) {
			return fmt.Errorf("node.reservedPorts[%d]: port %d is already reserved by host", i, port)
		}
	}
	if r := node.Retention; r.EventsDays < 1 || r.ConnectionsDays < 1 || r.AuditDays < 1 || r.PolicyVersions < 1 || r.DailyBackups < 1 {
		return fmt.Errorf("node.retention: retention values must be positive")
	}

	seenDev := map[string]struct{}{}
	seenInternal := map[string]struct{}{}
	seenHashes := map[string]string{}
	for i := range p.Devices {
		d := &p.Devices[i]
		loc := fmt.Sprintf("devices[%d](%s)", i, d.ID)
		if !protocol.ValidID(d.ID) {
			return fmt.Errorf("%s.id: %q does not match ^[a-z0-9][a-z0-9_-]{0,31}$", loc, d.ID)
		}
		if _, dup := seenDev[d.ID]; dup {
			return fmt.Errorf("%s: duplicate device id", loc)
		}
		seenDev[d.ID] = struct{}{}
		if d.InternalID == "" {
			return fmt.Errorf("%s.internalId: required", loc)
		}
		if _, dup := seenInternal[d.InternalID]; dup {
			return fmt.Errorf("%s.internalId: duplicate", loc)
		}
		seenInternal[d.InternalID] = struct{}{}
		if d.GroupID != "" && p.GroupByID(d.GroupID) == nil {
			return fmt.Errorf("%s.groupId: group %q not found", loc, d.GroupID)
		}
		if d.ExpiresAt != "" {
			if _, err := ParseTime(d.ExpiresAt); err != nil {
				return fmt.Errorf("%s.expiresAt: %v", loc, err)
			}
		}
		if len(d.TokenSlots) > 2 {
			return fmt.Errorf("%s.tokenSlots: at most 2 slots are allowed", loc)
		}
		for j, s := range d.TokenSlots {
			if s.ID == "" {
				return fmt.Errorf("%s.tokenSlots[%d].id: required", loc, j)
			}
			if !protocol.ValidTokenHash(s.Hash) {
				return fmt.Errorf("%s.tokenSlots[%d].hash: must be 64 lowercase hex characters", loc, j)
			}
			if owner, dup := seenHashes[s.Hash]; dup {
				return fmt.Errorf("%s.tokenSlots[%d]: duplicate token hash already used by %s", loc, j, owner)
			}
			seenHashes[s.Hash] = d.ID
			if s.AddedAt != "" {
				if _, err := ParseTime(s.AddedAt); err != nil {
					return fmt.Errorf("%s.tokenSlots[%d].addedAt: %v", loc, j, err)
				}
			}
		}
		mode := d.Mode
		if mode == "" {
			mode = DeviceModeLegacy
		}
		if mode != DeviceModeLegacy && mode != DeviceModeDomain {
			return fmt.Errorf("%s.mode: must be legacy or domain", loc)
		}
		domain := mode == DeviceModeDomain
		if len(d.PortRanges) > 0 {
			if err := protocol.CheckPortRanges(d.PortRanges, config.MaxPortRanges); err != nil {
				return fmt.Errorf("%s.portRanges: %v", loc, err)
			}
		} else if !domain {
			return fmt.Errorf("%s.portRanges: legacy devices require 1..%d ranges", loc, config.MaxPortRanges)
		}
		if len(d.SourceCidrs) > 0 {
			if err := protocol.CheckSourceCidrs(d.SourceCidrs, config.MaxSourceCidrs); err != nil {
				return fmt.Errorf("%s.sourceCidrs: %v", loc, err)
			}
		} else if !domain {
			return fmt.Errorf("%s.sourceCidrs: legacy devices require 1..%d entries", loc, config.MaxSourceCidrs)
		}
		if d.MaxRules < 1 || d.MaxRules > config.MaxDeviceRules {
			return fmt.Errorf("%s.maxRules: out of range", loc)
		}
		if d.MaxSessions < 1 || d.MaxSessions > config.MaxDeviceSessions {
			return fmt.Errorf("%s.maxSessions: out of range", loc)
		}
		if d.MaxPending < 1 || d.MaxPending > d.MaxSessions {
			return fmt.Errorf("%s.maxPending: must be 1..maxSessions", loc)
		}
		if d.MaxQueued < 0 || d.MaxQueued > d.MaxSessions {
			return fmt.Errorf("%s.maxQueued: must be 0..maxSessions", loc)
		}
		if !(d.BandwidthKbps == 0 || (d.BandwidthKbps >= 64 && d.BandwidthKbps <= 100000)) {
			return fmt.Errorf("%s.bandwidthKbps: must be 0 or 64..100000", loc)
		}
	}

	seenGroup := map[string]struct{}{}
	for i := range p.Groups {
		g := &p.Groups[i]
		loc := fmt.Sprintf("groups[%d](%s)", i, g.ID)
		if !protocol.ValidID(g.ID) {
			return fmt.Errorf("%s.id: invalid", loc)
		}
		if _, dup := seenGroup[g.ID]; dup {
			return fmt.Errorf("%s: duplicate group id", loc)
		}
		seenGroup[g.ID] = struct{}{}
		if g.MaxDevices < 0 || g.MaxRulesTotal < 0 || g.MaxSessionsTotal < 0 {
			return fmt.Errorf("%s: quota limits must be >= 0", loc)
		}
		if len(g.AllowedSourceCidrs) > 0 {
			if err := protocol.CheckSourceCidrs(g.AllowedSourceCidrs, config.MaxSourceCidrs); err != nil {
				return fmt.Errorf("%s.allowedSourceCidrs: %v", loc, err)
			}
		}
	}

	seenPool := map[string]struct{}{}
	for i := range p.PortPools {
		pl := &p.PortPools[i]
		loc := fmt.Sprintf("portPools[%d](%s)", i, pl.ID)
		if !protocol.ValidID(pl.ID) {
			return fmt.Errorf("%s.id: invalid", loc)
		}
		if _, dup := seenPool[pl.ID]; dup {
			return fmt.Errorf("%s: duplicate pool id", loc)
		}
		seenPool[pl.ID] = struct{}{}
		if pl.GroupID != "" && p.GroupByID(pl.GroupID) == nil {
			return fmt.Errorf("%s.groupId: group %q not found", loc, pl.GroupID)
		}
		if err := protocol.CheckPortRanges(pl.Ranges, 32); err != nil {
			return fmt.Errorf("%s.ranges: %v", loc, err)
		}
		for _, r := range pl.Ranges {
			for _, rp := range host.ReservedPorts {
				if rp >= r[0] && rp <= r[1] {
					return fmt.Errorf("%s.ranges: [%d,%d] intersects host reserved port %d", loc, r[0], r[1], rp)
				}
			}
			if int(host.ListenAddr.Port()) >= r[0] && int(host.ListenAddr.Port()) <= r[1] {
				return fmt.Errorf("%s.ranges: [%d,%d] intersects access listen port", loc, r[0], r[1])
			}
		}
	}
	// Group -> pool references.
	for i := range p.Groups {
		g := &p.Groups[i]
		for _, pid := range g.PortPoolIDs {
			if _, ok := seenPool[pid]; !ok {
				return fmt.Errorf("groups[%d](%s).portPoolIds: pool %q not found", i, g.ID, pid)
			}
		}
	}

	seenTpl := map[string]struct{}{}
	for i := range p.Templates {
		t := &p.Templates[i]
		loc := fmt.Sprintf("templates[%d](%s)", i, t.ID)
		if !protocol.ValidID(t.ID) {
			return fmt.Errorf("%s.id: invalid", loc)
		}
		if _, dup := seenTpl[t.ID]; dup {
			return fmt.Errorf("%s: duplicate template id", loc)
		}
		seenTpl[t.ID] = struct{}{}
		if t.GroupID != "" && p.GroupByID(t.GroupID) == nil {
			return fmt.Errorf("%s.groupId: group not found", loc)
		}
		if t.PortPoolID != "" {
			if _, ok := seenPool[t.PortPoolID]; !ok {
				return fmt.Errorf("%s.portPoolId: pool not found", loc)
			}
		}
		if len(t.SourceCidrs) > 0 {
			if err := protocol.CheckSourceCidrs(t.SourceCidrs, config.MaxSourceCidrs); err != nil {
				return fmt.Errorf("%s.sourceCidrs: %v", loc, err)
			}
		}
		if t.ValidityDays < 0 || t.ValidityDays > 3650 {
			return fmt.Errorf("%s.validityDays: out of range", loc)
		}
	}

	seenEntry := map[string]struct{}{}
	seenEntryRule := map[string]struct{}{}
	seenPort := map[int]string{}
	for i := range p.Entries {
		e := &p.Entries[i]
		loc := fmt.Sprintf("entries[%d](%s)", i, e.ID)
		if !protocol.ValidID(e.ID) {
			return fmt.Errorf("%s.id: invalid", loc)
		}
		if _, dup := seenEntry[e.ID]; dup {
			return fmt.Errorf("%s: duplicate entry id", loc)
		}
		seenEntry[e.ID] = struct{}{}
		d := p.DeviceByID(e.DeviceID)
		if d == nil {
			return fmt.Errorf("%s.deviceId: device %q not found", loc, e.DeviceID)
		}
		if !protocol.ValidID(e.RuleID) {
			return fmt.Errorf("%s.ruleId: invalid", loc)
		}
		if e.RemotePort < 1024 || e.RemotePort > 65535 {
			return fmt.Errorf("%s.remotePort: out of range 1024..65535", loc)
		}
		if host.ReservesPort(e.RemotePort) {
			return fmt.Errorf("%s.remotePort: port %d is reserved by host", loc, e.RemotePort)
		}
		for _, rp := range node.ReservedPorts {
			if rp == e.RemotePort {
				return fmt.Errorf("%s.remotePort: port %d is reserved by node policy", loc, e.RemotePort)
			}
		}
		if !d.AuthorizedPort(e.RemotePort) {
			return fmt.Errorf("%s.remotePort: port %d is outside device %s portRanges", loc, e.RemotePort, d.ID)
		}
		key := e.DeviceID + "/" + e.RuleID
		if _, dup := seenEntryRule[key]; dup {
			return fmt.Errorf("%s: duplicate entry for device/rule %s", loc, key)
		}
		seenEntryRule[key] = struct{}{}
		if other, dup := seenPort[e.RemotePort]; dup {
			return fmt.Errorf("%s.remotePort: port %d already owned by entry %s", loc, e.RemotePort, other)
		}
		seenPort[e.RemotePort] = e.ID
		if len(e.AllowedSources) > 0 {
			if err := protocol.CheckSourceCidrs(e.AllowedSources, config.MaxSourceCidrs); err != nil {
				return fmt.Errorf("%s.allowedSources: %v", loc, err)
			}
			for _, s := range e.AllowedSources {
				pref, _ := protocol.ParseIPv4Prefix(s)
				covered := false
				for _, dc := range d.SourceCidrs {
					dp, ok := protocol.ParseIPv4Prefix(dc)
					if ok && dp.Bits() <= pref.Bits() && dp.Contains(pref.Addr()) {
						covered = true
						break
					}
				}
				if !covered {
					return fmt.Errorf("%s.allowedSources: %s exceeds device %s authorized sources", loc, s, d.ID)
				}
			}
		}
		if e.SessionCap < 0 || e.SessionCap > 4 || e.BandwidthCap != 0 && (e.BandwidthCap < 64 || e.BandwidthCap > 100000) {
			return fmt.Errorf("%s: invalid entry session or bandwidth cap", loc)
		}
		if e.ExpectedMaxSessions < 0 || e.ExpectedIdleTimeoutSec < 0 || e.ExpectedBandwidthKbps < 0 {
			return fmt.Errorf("%s: expected limits must be >= 0", loc)
		}
		if e.ExpectedIdleTimeoutSec != 0 && (e.ExpectedIdleTimeoutSec < 30 || e.ExpectedIdleTimeoutSec > 86400) {
			return fmt.Errorf("%s.expectedIdleTimeoutSec: out of range 30..86400", loc)
		}
		if e.ExpectedBandwidthKbps != 0 && !(e.ExpectedBandwidthKbps >= 64 && e.ExpectedBandwidthKbps <= 100000) {
			return fmt.Errorf("%s.expectedBandwidthKbps: out of range", loc)
		}
		if e.ExpiresAt != "" {
			if _, err := ParseTime(e.ExpiresAt); err != nil {
				return fmt.Errorf("%s.expiresAt: %v", loc, err)
			}
		}
	}

	seenAccess := map[string]struct{}{}
	for i := range p.AccessSets {
		a := &p.AccessSets[i]
		loc := fmt.Sprintf("accessSets[%d](%s)", i, a.ID)
		if !protocol.ValidID(a.ID) {
			return fmt.Errorf("%s.id: invalid", loc)
		}
		if _, dup := seenAccess[a.ID]; dup {
			return fmt.Errorf("%s: duplicate access set id", loc)
		}
		seenAccess[a.ID] = struct{}{}
		if err := protocol.CheckSourceCidrs(a.CIDRs, config.MaxSourceCidrs); err != nil {
			return fmt.Errorf("%s.cidrs: %v", loc, err)
		}
	}

	for i := range p.Blocks {
		b := &p.Blocks[i]
		loc := fmt.Sprintf("blocks[%d](%s)", i, b.ID)
		if b.ID == "" {
			return fmt.Errorf("%s.id: required", loc)
		}
		if _, ok := protocol.ParseIPv4Prefix(b.CIDR); !ok {
			return fmt.Errorf("%s.cidr: invalid canonical IPv4 CIDR", loc)
		}
		switch b.Scope {
		case "node":
			if b.Target != "" {
				return fmt.Errorf("%s.target: must be empty for node scope", loc)
			}
		case "device":
			if p.DeviceByID(b.Target) == nil {
				return fmt.Errorf("%s.target: device not found", loc)
			}
		case "entry":
			if p.EntryByID(b.Target) == nil {
				return fmt.Errorf("%s.target: entry not found", loc)
			}
		default:
			return fmt.Errorf("%s.scope: must be node, device or entry", loc)
		}
		if b.Permanent && b.ExpiresAt != "" {
			return fmt.Errorf("%s: permanent block must not have expiresAt", loc)
		}
		if !b.Permanent {
			t, err := ParseTime(b.ExpiresAt)
			if err != nil || t.IsZero() {
				return fmt.Errorf("%s.expiresAt: finite block requires expiresAt", loc)
			}
		}
	}

	for i := range p.Maintenance {
		w := &p.Maintenance[i]
		loc := fmt.Sprintf("maintenance[%d](%s)", i, w.ID)
		if w.ID == "" {
			return fmt.Errorf("%s.id: required", loc)
		}
		switch w.Scope {
		case "node":
		case "group":
			if p.GroupByID(w.Target) == nil {
				return fmt.Errorf("%s.target: group not found", loc)
			}
		case "device":
			if p.DeviceByID(w.Target) == nil {
				return fmt.Errorf("%s.target: device not found", loc)
			}
		case "entry":
			if p.EntryByID(w.Target) == nil {
				return fmt.Errorf("%s.target: entry not found", loc)
			}
		default:
			return fmt.Errorf("%s.scope: invalid", loc)
		}
		st, err := ParseTime(w.StartsAt)
		if err != nil || st.IsZero() {
			return fmt.Errorf("%s.startsAt: required RFC3339 time", loc)
		}
		en, err := ParseTime(w.EndsAt)
		if err != nil || en.IsZero() || !en.After(st) {
			return fmt.Errorf("%s.endsAt: must be after startsAt", loc)
		}
		if w.Timezone != "" {
			if _, err := time.LoadLocation(w.Timezone); err != nil {
				return fmt.Errorf("%s.timezone: unknown timezone", loc)
			}
		}
		if w.TimeoutPolicy == "" {
			w.TimeoutPolicy = "continue_paused"
		}
		if w.TimeoutPolicy != "continue_paused" && w.TimeoutPolicy != "force_close" {
			return fmt.Errorf("%s.timeoutPolicy: invalid", loc)
		}
	}

	seenAlert := map[string]struct{}{}
	for i := range p.AlertRules {
		a := &p.AlertRules[i]
		if a.ID == "" {
			return fmt.Errorf("alertRules[%d].id: required", i)
		}
		if _, dup := seenAlert[a.ID]; dup {
			return fmt.Errorf("alertRules[%d]: duplicate id %q", i, a.ID)
		}
		seenAlert[a.ID] = struct{}{}
		switch a.Severity {
		case "info", "warning", "critical":
		default:
			return fmt.Errorf("alertRules[%d].severity: invalid", i)
		}
		if a.DurationSec < 0 || a.RecoverySec < 0 {
			return fmt.Errorf("alertRules[%d]: durations must be >= 0", i)
		}
	}

	// Final compilation reuses the native config validator (limits, ranges
	// against reserved ports, source CIDRs, FD budget, certificate loading).
	if _, err := p.CompileAt(host, time.Now()); err != nil {
		return err
	}
	return nil
}

// CompileAt builds the native relay configuration overlay for the policy.
// Devices whose authorization has expired are compiled as disabled and entry
// authorization remains enforced dynamically.
func (p *Policy) CompileAt(host *config.Config, now time.Time) (*config.Config, error) {
	if host == nil {
		return nil, fmt.Errorf("policy: nil host config")
	}
	if err := checkNodeLimits(host, &p.Node); err != nil {
		return nil, err
	}
	reserved := append([]int(nil), host.ReservedPorts...)
	seenRes := map[int]struct{}{}
	for _, port := range reserved {
		seenRes[port] = struct{}{}
	}
	for i, port := range p.Node.ReservedPorts {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("node.reservedPorts[%d]: out of range", i)
		}
		if _, dup := seenRes[port]; dup {
			return nil, fmt.Errorf("node.reservedPorts[%d]: duplicate port %d", i, port)
		}
		seenRes[port] = struct{}{}
		reserved = append(reserved, port)
	}
	devs := make([]map[string]any, 0, len(p.Devices))
	for i := range p.Devices {
		d := &p.Devices[i]
		enabled := d.Enabled
		if d.ExpiresAt != "" {
			if t, err := ParseTime(d.ExpiresAt); err == nil && !t.IsZero() && !now.Before(t) {
				enabled = false
			}
		}
		hashes := make([]string, 0, 2)
		for _, s := range d.TokenSlots {
			hashes = append(hashes, s.Hash)
		}
		if len(hashes) == 0 {
			// Sentinel digest that cannot match a real token; keeps the native
			// config valid for unregistered drafts while denying auth.
			hashes = append(hashes, strings.Repeat("0", 64))
		}
		ranges := make([][]int, 0, len(d.PortRanges))
		for _, r := range d.PortRanges {
			ranges = append(ranges, []int{r[0], r[1]})
		}
		mode := d.Mode
		if mode == "" {
			mode = DeviceModeLegacy
		}
		devs = append(devs, map[string]any{
			"id": d.ID, "internalId": d.InternalID, "mode": mode, "enabled": enabled,
			"tokenHashes": hashes,
			"portRanges":  ranges, "sourceCidrs": append([]string(nil), d.SourceCidrs...),
			"maxRules": d.MaxRules, "maxSessions": d.MaxSessions,
			"maxPending": d.MaxPending, "maxQueued": d.MaxQueued,
			"bandwidthKbps": d.BandwidthKbps,
		})
	}
	doc := map[string]any{
		"listen": host.Listen, "publicBind": host.PublicBind,
		"certFile": host.CertFile, "keyFile": host.KeyFile,
		"businessListen": host.BusinessListen, "upstreamCaFile": host.UpstreamCAFile,
		"reservedPorts": reserved,
		"maxSessions":   p.Node.MaxSessions, "maxPending": p.Node.MaxPending,
		"maxQueued": p.Node.MaxQueued, "queueTimeoutMs": p.Node.QueueTimeoutMs,
		"devices": devs,
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("compile policy: %w", err)
	}
	cfg, err := config.ParseManaged(data)
	if err != nil {
		return nil, fmt.Errorf("compile policy: %w", err)
	}
	return cfg, nil
}

func checkNodeLimits(host *config.Config, n *NodeSettings) error {
	if n.MaxSessions < 1 || n.MaxSessions > 1024 {
		return fmt.Errorf("node.maxSessions: out of range 1..1024")
	}
	if n.MaxSessions > host.MaxSessions {
		return fmt.Errorf("node.maxSessions: %d exceeds host hard cap %d", n.MaxSessions, host.MaxSessions)
	}
	if n.MaxPending < 1 || n.MaxPending > n.MaxSessions {
		return fmt.Errorf("node.maxPending: must be 1..node.maxSessions")
	}
	if n.MaxPending > host.MaxPending {
		return fmt.Errorf("node.maxPending: %d exceeds host hard cap %d", n.MaxPending, host.MaxPending)
	}
	if n.MaxQueued < 0 || n.MaxQueued > n.MaxSessions {
		return fmt.Errorf("node.maxQueued: must be 0..node.maxSessions")
	}
	if n.MaxQueued > host.MaxQueued {
		return fmt.Errorf("node.maxQueued: %d exceeds host hard cap %d", n.MaxQueued, host.MaxQueued)
	}
	if n.QueueTimeoutMs < 0 || n.QueueTimeoutMs > 2000 {
		return fmt.Errorf("node.queueTimeoutMs: out of range 0..2000")
	}
	if n.QueueTimeoutMs > host.QueueTimeoutMs {
		return fmt.Errorf("node.queueTimeoutMs: %d exceeds host hard cap %d", n.QueueTimeoutMs, host.QueueTimeoutMs)
	}
	return nil
}

// Compile compiles against the current time.
func (p *Policy) Compile(host *config.Config) (*config.Config, error) {
	return p.CompileAt(host, time.Now())
}

// HashPolicy returns a stable SHA-256 hex digest of the canonical policy JSON.
func HashPolicy(p *Policy) string {
	if p == nil {
		return ""
	}
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// EffectiveSourcePrefixes intersects rule sources with an entry's configured
// whitelist. Both inputs are canonical CIDRs. The returned slices preserve
// rule order where possible.
func EffectiveSourcePrefixes(ruleSources []string, entrySources []string) []string {
	if len(entrySources) == 0 {
		return append([]string(nil), ruleSources...)
	}
	var out []string
	for _, rs := range ruleSources {
		p, ok := protocol.ParseIPv4Prefix(rs)
		if !ok {
			continue
		}
		// Keep the narrowest intersection with each entry prefix. If an entry
		// prefix contains the rule prefix, the rule prefix is already narrower.
		for _, es := range entrySources {
			ep, ok := protocol.ParseIPv4Prefix(es)
			if !ok {
				continue
			}
			var inter netip.Prefix
			switch {
			case ep.Bits() <= p.Bits() && ep.Contains(p.Addr()):
				inter = p
			case p.Bits() <= ep.Bits() && p.Contains(ep.Addr()):
				inter = ep
			default:
				continue
			}
			s := inter.String()
			if !containsString(out, s) {
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	return out
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
