package admin

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"yeebox/server/internal/audit"
	"yeebox/server/internal/config"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/telemetry"
)

func isTokenIssueType(t string) bool {
	switch t {
	case "device.create", "device.credentials.issue", "device.token.issue",
		"device.credentials.reissue", "device.token.reissue", "device.reissue",
		"device.unbind":
		return true
	}
	return false
}

func isDomainPauseType(t string) bool {
	return t == "domain.pause" || t == "domain.resume" || t == "rule.pause" || t == "rule.resume"
}

func isDomainResumeType(t string) bool {
	return t == "domain.resume" || t == "rule.resume"
}

func isDeviceConversion(cr *changeRequest, cur *policy.Policy) bool {
	if cr == nil || cr.Type != "device.update" || cr.Device == nil || cur == nil {
		return false
	}
	d := cur.DeviceByID(cr.DeviceID)
	return d != nil && !d.IsDomain() && cr.Device.Mode == policy.DeviceModeDomain
}

// Impact summarises what applying a change will affect, computed from the
// current live state without mutating anything.
type Impact struct {
	ControlsToClose      int      `json:"controlsToClose"`
	SessionsToClose      int      `json:"sessionsToClose"`
	QueuedToCancel       int      `json:"queuedToCancel"`
	PortsToReserve       []int    `json:"portsToReserve"`
	PortsToRelease       []int    `json:"portsToRelease"`
	DevicesAffected      []string `json:"devicesAffected"`
	EntriesAffected      []string `json:"entriesAffected"`
	Warnings             []string `json:"warnings"`
	AffectedSessions     int      `json:"affectedSessions"`
	RequiresReauth       bool     `json:"requiresReauth"`
	RequiresApproval     bool     `json:"requiresApproval"`
	ConfirmHint          string   `json:"confirmHint,omitempty"`
	ConfirmType          string   `json:"confirmType,omitempty"`
	Verification         string   `json:"verification"`
	AuthorizationMissing []string `json:"authorizationMissing,omitempty"`
}

type accountInput struct {
	Username    *string   `json:"username"`
	DisplayName *string   `json:"displayName"`
	Role        *string   `json:"role"`
	Groups      *[]string `json:"groups"`
}

type accountMutation struct {
	Kind      string        `json:"kind"`
	AccountID string        `json:"accountId,omitempty"`
	Username  string        `json:"username,omitempty"`
	Input     *accountInput `json:"input,omitempty"`
	Role      string        `json:"role,omitempty"`
}

type changeRequest struct {
	Type          string
	Reason        string
	Confirm       string
	DeviceID      string
	RuleID        string
	ResetBinding  bool
	EntryID       string
	GroupID       string
	TemplateID    string
	PoolID        string
	AccessSetID   string
	BlockID       string
	MaintenanceID string
	AlertRuleID   string
	AccountID     string
	BackupID      string
	Version       *int
	SlotID        string
	TokenHash     string
	Label         string
	ExpiresAt     string
	DeviceIDs     []string
	Device        *policy.Device
	Entry         *policy.Entry
	Group         *policy.Group
	Template      *policy.Template
	Pool          *policy.PortPool
	AccessSet     *policy.AccessSet
	Block         *policy.Block
	Maintenance   *policy.Maintenance
	AlertRule     *policy.AlertRule
	Node          *policy.NodeSettings
	Account       *accountInput
}

// previewRecord is an immutable 60-second preview bound to a user, version,
// content digest and runtime generation state.
type previewRecord struct {
	ID               string
	UserID           string
	Username         string
	Type             string
	Reason           string
	BaseVersion      int
	Candidate        *policy.Policy
	AccountMutation  *accountMutation
	Diff             []audit.Diff
	Impact           Impact
	RequiresApproval bool
	RequiresReauth   bool
	ConfirmType      string
	ConfirmHint      string
	Verification     string
	StateHash        string
	Digest           string
	Target           string
	TargetCount      int
	PolicyChanging   bool
	Request          *changeRequest
	ExpiresAt        time.Time
	CreatedAt        time.Time
	PreviewResponse  map[string]any
}

type pendingChange struct {
	ID              string           `json:"id"`
	Type            string           `json:"type"`
	Reason          string           `json:"reason"`
	RequesterID     string           `json:"requesterId"`
	Requester       string           `json:"requester"`
	RequesterRole   string           `json:"requesterRole"`
	BaseVersion     int              `json:"baseVersion"`
	Candidate       *policy.Policy   `json:"candidate"`
	AccountMutation *accountMutation `json:"accountMutation,omitempty"`
	Diff            []audit.Diff     `json:"diff"`
	Impact          Impact           `json:"impact"`
	Confirm         string           `json:"confirm,omitempty"`
	Digest          string           `json:"digest"`
	StateHash       string           `json:"stateHash"`
	PolicyChanging  bool             `json:"policyChanging"`
	Target          string           `json:"target,omitempty"`
	TargetCount     int              `json:"targetCount,omitempty"`
	Verification    string           `json:"verification"`
	Request         *changeRequest   `json:"request,omitempty"`
	RequiresReauth  bool             `json:"requiresReauth"`
	CreatedAt       time.Time        `json:"createdAt"`
	UpdatedAt       time.Time        `json:"updatedAt"`
	Status          string           `json:"status"` // pending_approval | applied | rejected | withdrawn
	ApproverID      string           `json:"approverId,omitempty"`
	Approver        string           `json:"approver,omitempty"`
	DecisionReason  string           `json:"decisionReason,omitempty"`
	OperationID     string           `json:"operationId,omitempty"`
	AfterVersion    int              `json:"afterVersion,omitempty"`
}

// ChangeRecord is an applied change kept for the change history view.
type ChangeRecord struct {
	ID           string       `json:"id"`
	Type         string       `json:"type"`
	Reason       string       `json:"reason"`
	Actor        string       `json:"actor"`
	ActorRole    string       `json:"actorRole"`
	Requester    string       `json:"requester,omitempty"`
	Approver     string       `json:"approver,omitempty"`
	Status       string       `json:"status"`
	BaseVersion  int          `json:"baseVersion"`
	AfterVersion int          `json:"afterVersion"`
	Diff         []audit.Diff `json:"diff"`
	Impact       Impact       `json:"impact"`
	CreatedAt    time.Time    `json:"createdAt"`
	FinishedAt   time.Time    `json:"finishedAt,omitempty"`
	Verification string       `json:"verification"`
	OperationID  string       `json:"operationId,omitempty"`
	Error        string       `json:"error,omitempty"`
}

type OperationItem struct {
	Target  string `json:"target"`
	Status  string `json:"status"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// Operation tracks a change or runtime action task (section 9.1).
type Operation struct {
	ID                   string          `json:"id"`
	Kind                 string          `json:"kind"` // change | action
	Type                 string          `json:"type"`
	Action               string          `json:"action,omitempty"`
	Status               string          `json:"status"` // pending_approval | queued | running | succeeded | partial_success | failed | result_unverified | canceled
	RequestedBy          string          `json:"requestedBy"`
	ApprovedBy           string          `json:"approvedBy,omitempty"`
	Reason               string          `json:"reason,omitempty"`
	Targets              []string        `json:"targets,omitempty"`
	Items                []OperationItem `json:"items,omitempty"`
	CreatedAt            time.Time       `json:"createdAt"`
	StartedAt            time.Time       `json:"startedAt,omitempty"`
	FinishedAt           time.Time       `json:"finishedAt,omitempty"`
	CanCancel            bool            `json:"canCancel"`
	Error                string          `json:"error,omitempty"`
	RelatedID            string          `json:"relatedId,omitempty"`
	Verification         string          `json:"verification,omitempty"`
	ExpectedVersionAfter int             `json:"expectedVersionAfter,omitempty"`
	RequestID            string          `json:"requestId,omitempty"`
	IdempotencyKey       string          `json:"-"`
	AccountVersion       int             `json:"accountVersion,omitempty"`
}

type idempotencyRecord struct {
	Key         string
	UserID      string
	ContentHash string
	Status      int
	Body        map[string]any
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// orderedKeys returns map keys sorted for deterministic processing.
func orderedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func typeAllowedKeys(t string) ([]string, bool) {
	base := []string{"type", "reason"}
	switch t {
	case "device.create":
		return append(base, "device"), true
	case "device.update":
		return append(base, "deviceId", "device"), true
	case "device.enable", "device.disable", "device.retire":
		return append(base, "deviceId"), true
	case "device.renew":
		return append(base, "deviceId", "expiresAt"), true
	case "device.move":
		return append(base, "deviceId", "groupId"), true
	case "device.credentials.add":
		return append(base, "deviceId", "tokenHash", "label"), true
	case "device.credentials.remove":
		return append(base, "deviceId", "slotId"), true
	case "device.credentials.issue", "device.token.issue", "device.credentials.reissue",
		"device.token.reissue", "device.unbind":
		return append(base, "deviceId", "resetBinding"), true
	case "device.reissue":
		return append(base, "deviceId", "resetBinding"), true
	case "domain.pause", "domain.resume", "rule.pause", "rule.resume":
		return append(base, "deviceId", "ruleId"), true
	case "entry.create":
		return append(base, "entry"), true
	case "entry.update":
		return append(base, "entryId", "entry"), true
	case "entry.pause", "entry.resume", "entry.delete":
		return append(base, "entryId"), true
	case "group.create":
		return append(base, "group"), true
	case "group.update":
		return append(base, "groupId", "group"), true
	case "group.delete":
		return append(base, "groupId"), true
	case "template.create":
		return append(base, "template"), true
	case "template.update":
		return append(base, "templateId", "template"), true
	case "template.delete":
		return append(base, "templateId"), true
	case "template.apply":
		return append(base, "templateId", "deviceIds"), true
	case "pool.create":
		return append(base, "pool"), true
	case "pool.update":
		return append(base, "poolId", "pool"), true
	case "pool.delete":
		return append(base, "poolId"), true
	case "accessSet.create":
		return append(base, "accessSet"), true
	case "accessSet.update":
		return append(base, "accessSetId", "accessSet"), true
	case "accessSet.delete":
		return append(base, "accessSetId"), true
	case "block.create":
		return append(base, "block"), true
	case "block.delete":
		return append(base, "blockId"), true
	case "maintenance.create":
		return append(base, "maintenance"), true
	case "maintenance.delete":
		return append(base, "maintenanceId"), true
	case "alertRule.update":
		return append(base, "alertRuleId", "alertRule"), true
	case "node.update":
		return append(base, "node"), true
	case "backup.restore":
		return append(base, "backupId", "version"), true
	case "account.create":
		return append(base, "account"), true
	case "account.update":
		return append(base, "accountId", "account"), true
	case "account.disable", "account.enable", "account.unlock", "account.issue-activation", "account.delete":
		return append(base, "accountId"), true
	}
	return nil, false
}

func policyChangingType(t string) bool {
	return !strings.HasPrefix(t, "account.")
}

// parseChangeRequest strictly validates the top-level whitelist for reqType
// and decodes the typed payload fields.
func parseChangeRequest(raw []byte, requireReason bool) (*changeRequest, error) {
	m, err := decodeStrictObject(raw)
	if err != nil {
		return nil, err
	}
	var reqType string
	if err := decodeField(m, "type", &reqType, true); err != nil {
		return nil, err
	}
	allowed, ok := typeAllowedKeys(reqType)
	if !ok {
		return nil, fmt.Errorf("unsupported change type %q", reqType)
	}
	if err := hasOnlyKeys(m, allowed...); err != nil {
		return nil, err
	}
	cr := &changeRequest{Type: reqType}
	if err := decodeField(m, "reason", &cr.Reason, requireReason); err != nil {
		return nil, err
	}
	if requireReason && strings.TrimSpace(cr.Reason) == "" {
		return nil, fmt.Errorf("reason: a non-empty change reason is required")
	}
	getStr := func(key string, required bool) (string, error) {
		if _, ok := m[key]; !ok {
			if required {
				return "", fmt.Errorf("missing required field %q", key)
			}
			return "", nil
		}
		var s string
		if err := decodeField(m, key, &s, true); err != nil {
			return "", err
		}
		return s, nil
	}
	var e error
	read := map[string]*string{
		"deviceId": &cr.DeviceID, "ruleId": &cr.RuleID, "entryId": &cr.EntryID, "groupId": &cr.GroupID,
		"templateId": &cr.TemplateID, "poolId": &cr.PoolID, "accessSetId": &cr.AccessSetID,
		"blockId": &cr.BlockID, "maintenanceId": &cr.MaintenanceID, "alertRuleId": &cr.AlertRuleID,
		"accountId": &cr.AccountID, "backupId": &cr.BackupID, "slotId": &cr.SlotID,
		"tokenHash": &cr.TokenHash, "label": &cr.Label, "expiresAt": &cr.ExpiresAt,
	}
	if raw, ok := m["resetBinding"]; ok {
		if err := decodeStrictJSON(raw, &cr.ResetBinding); err != nil {
			return nil, fmt.Errorf("resetBinding must be a boolean")
		}
	}
	// groupId is a target for device.move but a lookup id for group.update/delete.
	for key, dst := range read {
		if _, ok := m[key]; !ok {
			continue
		}
		if key == "groupId" && reqType == "device.move" {
			// still decoded into GroupID
		}
		if *dst, e = getStr(key, false); e != nil {
			return nil, e
		}
	}
	// Required identifiers per type.
	requiredID := map[string]string{
		"device.update": "deviceId", "device.enable": "deviceId", "device.disable": "deviceId",
		"device.retire": "deviceId", "device.renew": "deviceId", "device.move": "deviceId",
		"device.credentials.add": "deviceId", "device.credentials.remove": "deviceId",
		"device.credentials.issue": "deviceId", "device.token.issue": "deviceId",
		"device.credentials.reissue": "deviceId", "device.token.reissue": "deviceId",
		"device.reissue": "deviceId", "device.unbind": "deviceId",
		"domain.pause": "deviceId", "domain.resume": "deviceId",
		"rule.pause": "deviceId", "rule.resume": "deviceId",
		"entry.update": "entryId", "entry.pause": "entryId", "entry.resume": "entryId", "entry.delete": "entryId",
		"group.update": "groupId", "group.delete": "groupId",
		"template.update": "templateId", "template.delete": "templateId", "template.apply": "templateId",
		"pool.update": "poolId", "pool.delete": "poolId",
		"accessSet.update": "accessSetId", "accessSet.delete": "accessSetId",
		"block.delete": "blockId", "maintenance.delete": "maintenanceId",
		"alertRule.update": "alertRuleId",
		"account.update":   "accountId", "account.disable": "accountId", "account.enable": "accountId",
		"account.unlock": "accountId", "account.issue-activation": "accountId", "account.delete": "accountId",
	}
	if key, need := requiredID[reqType]; need {
		found := false
		for k := range m {
			if k == key {
				found = true
				break
			}
		}
		if !found || strings.TrimSpace(mapValue(&cr.DeviceID, &cr.EntryID, &cr.GroupID, &cr.TemplateID, &cr.PoolID, &cr.AccessSetID, &cr.BlockID, &cr.MaintenanceID, &cr.AlertRuleID, &cr.AccountID, key)) == "" {
			return nil, fmt.Errorf("missing required field %q", key)
		}
	}
	if reqType == "device.move" {
		if strings.TrimSpace(cr.GroupID) == "" {
			return nil, fmt.Errorf("groupId: required")
		}
	}
	if reqType == "domain.pause" || reqType == "domain.resume" || reqType == "rule.pause" || reqType == "rule.resume" {
		if strings.TrimSpace(cr.RuleID) == "" {
			return nil, fmt.Errorf("ruleId: required")
		}
	}
	if reqType == "device.credentials.add" {
		if strings.TrimSpace(cr.TokenHash) == "" {
			return nil, fmt.Errorf("tokenHash: required")
		}
	}
	if reqType == "device.credentials.remove" && strings.TrimSpace(cr.SlotID) == "" {
		return nil, fmt.Errorf("slotId: required")
	}
	if reqType == "backup.restore" {
		if cr.BackupID == "" && m["version"] == nil {
			return nil, fmt.Errorf("backupId or version is required")
		}
		if _, ok := m["version"]; ok {
			var v int
			if err := decodeField(m, "version", &v, true); err != nil {
				return nil, err
			}
			cr.Version = &v
		}
	}
	switch reqType {
	case "device.create", "device.update":
		cr.Device = &policy.Device{}
		if err := decodeField(m, "device", cr.Device, true); err != nil {
			return nil, err
		}
	case "entry.create", "entry.update":
		cr.Entry = &policy.Entry{}
		if err := decodeField(m, "entry", cr.Entry, true); err != nil {
			return nil, err
		}
	case "group.create", "group.update":
		cr.Group = &policy.Group{}
		if err := decodeField(m, "group", cr.Group, true); err != nil {
			return nil, err
		}
	case "template.create", "template.update":
		cr.Template = &policy.Template{}
		if err := decodeField(m, "template", cr.Template, true); err != nil {
			return nil, err
		}
	case "pool.create", "pool.update":
		cr.Pool = &policy.PortPool{}
		if err := decodeField(m, "pool", cr.Pool, true); err != nil {
			return nil, err
		}
	case "accessSet.create", "accessSet.update":
		cr.AccessSet = &policy.AccessSet{}
		if err := decodeField(m, "accessSet", cr.AccessSet, true); err != nil {
			return nil, err
		}
	case "block.create":
		cr.Block = &policy.Block{}
		if err := decodeField(m, "block", cr.Block, true); err != nil {
			return nil, err
		}
	case "maintenance.create":
		cr.Maintenance = &policy.Maintenance{}
		if err := decodeField(m, "maintenance", cr.Maintenance, true); err != nil {
			return nil, err
		}
	case "alertRule.update":
		cr.AlertRule = &policy.AlertRule{}
		if err := decodeField(m, "alertRule", cr.AlertRule, true); err != nil {
			return nil, err
		}
	case "node.update":
		cr.Node = &policy.NodeSettings{}
		if err := decodeField(m, "node", cr.Node, true); err != nil {
			return nil, err
		}
	case "account.create", "account.update":
		cr.Account = &accountInput{}
		if err := decodeField(m, "account", cr.Account, true); err != nil {
			return nil, err
		}
	case "template.apply":
		if err := decodeField(m, "deviceIds", &cr.DeviceIDs, true); err != nil {
			return nil, err
		}
		if len(cr.DeviceIDs) == 0 {
			return nil, fmt.Errorf("deviceIds: at least one device is required")
		}
	}
	return cr, nil
}

func mapValue(deviceID, entryID, groupID, templateID, poolID, accessSetID, blockID, maintenanceID, alertRuleID, accountID *string, key string) string {
	switch key {
	case "deviceId":
		return *deviceID
	case "entryId":
		return *entryID
	case "groupId":
		return *groupID
	case "templateId":
		return *templateID
	case "poolId":
		return *poolID
	case "accessSetId":
		return *accessSetID
	case "blockId":
		return *blockID
	case "maintenanceId":
		return *maintenanceID
	case "alertRuleId":
		return *alertRuleID
	case "accountId":
		return *accountID
	}
	return ""
}

func cloneNode(n policy.NodeSettings) policy.NodeSettings {
	if n.ReservedPorts != nil {
		n.ReservedPorts = append([]int(nil), n.ReservedPorts...)
	}
	if n.Retention != (policy.RetentionSettings{}) {
		cp := n
		cp.Retention = n.Retention
		return cp
	}
	return n
}

func normalizeForCreateDevice(d *policy.Device, now time.Time) {
	if d.InternalID == "" {
		d.InternalID = policy.NewID("dev_", 8)
	}
	if d.DisplayName == "" {
		d.DisplayName = d.ID
	}
	if d.Tags == nil {
		d.Tags = []string{}
	}
	if d.TokenSlots == nil {
		d.TokenSlots = []policy.TokenSlot{}
	}
	for i := range d.TokenSlots {
		if d.TokenSlots[i].ID == "" {
			d.TokenSlots[i].ID = "slot-" + policy.NewID("", 3)
		}
		if d.TokenSlots[i].AddedAt == "" {
			d.TokenSlots[i].AddedAt = policy.FormatTime(now)
		}
	}
	if d.SourceCidrs == nil {
		d.SourceCidrs = []string{}
	}
	if d.PortRanges == nil {
		d.PortRanges = [][2]int{}
	}
	d.CreatedAt = policy.FormatTime(now)
	d.UpdatedAt = policy.FormatTime(now)
	d.RetiredAt = ""
}

// buildCandidate produces the candidate policy and optional account mutation
// for a parsed change request against current.
func (s *Server) buildCandidate(acc Account, cr *changeRequest, current *policy.Policy, now time.Time) (*policy.Policy, *accountMutation, error) {
	cand := current.Clone()
	// Reset server-managed timestamps on the candidate; new ones are applied.
	switch cr.Type {
	case "device.create":
		d := *cr.Device
		d.InternalID = ""
		d.CreatedAt = ""
		d.RetiredAt = ""
		d.TokenSlots = []policy.TokenSlot{}
		if strings.TrimSpace(d.ID) == "" {
			d.ID = policy.NewBusinessID("dev")
		}
		if d.Mode == "" {
			d.Mode = policy.DeviceModeDomain
		}
		if d.Mode != policy.DeviceModeDomain {
			return nil, nil, fmt.Errorf("new devices must use domain mode")
		}
		if strings.TrimSpace(d.DisplayName) == "" {
			id := d.ID
			if len(id) > 4 {
				id = id[len(id)-4:]
			}
			d.DisplayName = "设备 " + strings.ToUpper(id)
		}
		d.Enabled = true
		d.Owner = ""
		d.RegisteredOnly = false
		if d.Mode == policy.DeviceModeDomain {
			d.PortRanges = [][2]int{}
			d.SourceCidrs = []string{}
		}
		if d.GroupID == "" && acc.Role == RoleDeviceAdmin && len(acc.Groups) == 1 {
			d.GroupID = acc.Groups[0]
		}
		if d.MaxRules == 0 {
			d.MaxRules = config.MaxDeviceRules
		}
		if d.MaxSessions == 0 {
			d.MaxSessions = config.MaxDeviceSessions
		}
		if d.MaxPending == 0 {
			d.MaxPending = 2
			if d.MaxPending > d.MaxSessions {
				d.MaxPending = d.MaxSessions
			}
		}
		if d.MaxQueued == 0 {
			d.MaxQueued = 2
			if d.MaxQueued > d.MaxSessions {
				d.MaxQueued = d.MaxSessions
			}
		}
		normalizeForCreateDevice(&d, now)
		cand.Devices = append(cand.Devices, d)
		// Record the assigned management id in the preview request so apply can
		// attach the one-time token to the right device.
		cr.Device.ID = d.ID
		cr.Device.InternalID = d.InternalID
		cr.Device.Mode = d.Mode
	case "device.update":
		idx := -1
		for i := range cand.Devices {
			if cand.Devices[i].ID == cr.DeviceID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("device %q not found", cr.DeviceID)
		}
		cur := cand.Devices[idx]
		// Keep identity, credentials and enabled state protected from generic
		// update; credentials and enable/disable have dedicated change types.
		// A legacy device may explicitly convert to domain mode once; the old
		// entries, token and control connection are revoked by the conversion.
		converting := !cur.IsDomain() && cr.Device.Mode == policy.DeviceModeDomain
		if cur.IsDomain() && cr.Device.Mode != "" && cr.Device.Mode != policy.DeviceModeDomain {
			return nil, nil, fmt.Errorf("domain-mode devices cannot switch to legacy mode")
		}
		if !cur.IsDomain() && cr.Device.Mode != "" && cr.Device.Mode != policy.DeviceModeLegacy && !converting {
			return nil, nil, fmt.Errorf("invalid device mode %q", cr.Device.Mode)
		}
		next := *cr.Device
		next.InternalID = cur.InternalID
		next.ID = cur.ID
		next.Mode = cur.Mode
		if converting {
			next.Mode = policy.DeviceModeDomain
		}
		next.TokenSlots = cur.TokenSlots
		next.Enabled = cur.Enabled
		next.CreatedAt = cur.CreatedAt
		next.RetiredAt = ""
		next.Owner = cur.Owner
		next.RegisteredOnly = cur.RegisteredOnly
		if converting {
			next.RegisteredOnly = false
		}
		if next.DisplayName == "" {
			next.DisplayName = cur.DisplayName
		}
		if next.DisplayName == "" {
			next.DisplayName = cur.ID
		}
		if next.GroupID == "" {
			next.GroupID = cur.GroupID
		}
		if next.Tags == nil {
			next.Tags = []string{}
		}
		if cur.IsDomain() || converting {
			next.PortRanges = [][2]int{}
			next.SourceCidrs = []string{}
		} else {
			if next.SourceCidrs == nil {
				next.SourceCidrs = cur.SourceCidrs
			}
			if next.PortRanges == nil {
				next.PortRanges = cur.PortRanges
			}
		}
		if converting {
			// Revoke legacy entries and any blocks/windows tied to them.
			removedEntries := map[string]bool{}
			entries := cand.Entries[:0]
			for _, en := range cand.Entries {
				if en.DeviceID == cur.ID {
					removedEntries[en.ID] = true
					continue
				}
				entries = append(entries, en)
			}
			cand.Entries = entries
			blocks := cand.Blocks[:0]
			for _, b := range cand.Blocks {
				if (b.Scope == "device" && b.Target == cur.ID) ||
					(b.Scope == "entry" && removedEntries[b.Target]) {
					continue
				}
				blocks = append(blocks, b)
			}
			cand.Blocks = blocks
			maint := cand.Maintenance[:0]
			for _, w := range cand.Maintenance {
				if (w.Scope == "device" && w.Target == cur.ID) ||
					(w.Scope == "entry" && removedEntries[w.Target]) {
					continue
				}
				maint = append(maint, w)
			}
			cand.Maintenance = maint
		}
		next.UpdatedAt = policy.FormatTime(now)
		cand.Devices[idx] = next
	case "device.credentials.issue", "device.token.issue", "device.credentials.reissue",
		"device.token.reissue", "device.reissue", "device.unbind":
		d := cand.DeviceByID(cr.DeviceID)
		if d == nil {
			return nil, nil, fmt.Errorf("device %q not found", cr.DeviceID)
		}
		return current.Clone(), nil, nil
	case "domain.pause", "domain.resume", "rule.pause", "rule.resume":
		d := cand.DeviceByID(cr.DeviceID)
		if d == nil {
			return nil, nil, fmt.Errorf("device %q not found", cr.DeviceID)
		}
		if !d.IsDomain() {
			return nil, nil, fmt.Errorf("device %q is not a domain-mode device", cr.DeviceID)
		}
		if !s.store.Ephemeral() {
			if _, ok, err := s.store.CurrentDomain(d.InternalID, cr.RuleID); err != nil {
				return nil, nil, err
			} else if !ok {
				return nil, nil, fmt.Errorf("domain rule %q not found on device %q", cr.RuleID, cr.DeviceID)
			}
		}
		return current.Clone(), nil, nil
	case "device.enable", "device.disable":
		d := cand.DeviceByID(cr.DeviceID)
		if d == nil {
			return nil, nil, fmt.Errorf("device %q not found", cr.DeviceID)
		}
		d.Enabled = cr.Type == "device.enable"
		d.UpdatedAt = policy.FormatTime(now)
	case "device.renew":
		d := cand.DeviceByID(cr.DeviceID)
		if d == nil {
			return nil, nil, fmt.Errorf("device %q not found", cr.DeviceID)
		}
		if strings.TrimSpace(cr.ExpiresAt) == "" {
			return nil, nil, fmt.Errorf("expiresAt: required")
		}
		if _, err := policy.ParseTime(cr.ExpiresAt); err != nil {
			return nil, nil, fmt.Errorf("expiresAt: %v", err)
		}
		d.ExpiresAt = cr.ExpiresAt
		d.UpdatedAt = policy.FormatTime(now)
	case "device.move":
		d := cand.DeviceByID(cr.DeviceID)
		if d == nil {
			return nil, nil, fmt.Errorf("device %q not found", cr.DeviceID)
		}
		if cr.GroupID != "" && cand.GroupByID(cr.GroupID) == nil {
			return nil, nil, fmt.Errorf("target group %q not found", cr.GroupID)
		}
		d.GroupID = cr.GroupID
		d.UpdatedAt = policy.FormatTime(now)
	case "device.credentials.add":
		d := cand.DeviceByID(cr.DeviceID)
		if d == nil {
			return nil, nil, fmt.Errorf("device %q not found", cr.DeviceID)
		}
		if !protocol.ValidTokenHash(cr.TokenHash) {
			return nil, nil, fmt.Errorf("tokenHash: must be 64 lowercase hex characters")
		}
		if len(d.TokenSlots) >= 2 {
			return nil, nil, fmt.Errorf("device already has 2 credential slots; remove an unused slot first")
		}
		if s.store.IsHashRevoked(cr.TokenHash) {
			return nil, nil, fmt.Errorf("tokenHash: digest is revoked and cannot be reused")
		}
		for _, sl := range d.TokenSlots {
			if sl.Hash == cr.TokenHash {
				return nil, nil, fmt.Errorf("tokenHash: already registered on this device")
			}
		}
		for _, other := range cand.Devices {
			if other.ID == d.ID {
				continue
			}
			for _, sl := range other.TokenSlots {
				if sl.Hash == cr.TokenHash {
					return nil, nil, fmt.Errorf("tokenHash: already registered on another device")
				}
			}
		}
		d.TokenSlots = append(d.TokenSlots, policy.TokenSlot{
			ID: "slot-" + policy.NewID("", 3), Hash: cr.TokenHash, Label: cr.Label, AddedAt: policy.FormatTime(now),
		})
		d.UpdatedAt = policy.FormatTime(now)
	case "device.credentials.remove":
		d := cand.DeviceByID(cr.DeviceID)
		if d == nil {
			return nil, nil, fmt.Errorf("device %q not found", cr.DeviceID)
		}
		found := -1
		for i, sl := range d.TokenSlots {
			if sl.ID == cr.SlotID {
				found = i
				break
			}
		}
		if found < 0 {
			return nil, nil, fmt.Errorf("credential slot %q not found", cr.SlotID)
		}
		d.TokenSlots = append(d.TokenSlots[:found], d.TokenSlots[found+1:]...)
		d.UpdatedAt = policy.FormatTime(now)
	case "device.retire":
		idx := -1
		for i := range cand.Devices {
			if cand.Devices[i].ID == cr.DeviceID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("device %q not found", cr.DeviceID)
		}
		if len(cand.Devices) <= 1 {
			return nil, nil, fmt.Errorf("at least one device record must be kept; disable the last device instead")
		}
		d := cand.Devices[idx]
		// Remove entries, blocks and maintenance targeting the device/entries.
		removedEntries := map[string]bool{}
		entries := cand.Entries[:0]
		for _, en := range cand.Entries {
			if en.DeviceID == d.ID {
				removedEntries[en.ID] = true
				continue
			}
			entries = append(entries, en)
		}
		cand.Entries = entries
		blocks := cand.Blocks[:0]
		for _, b := range cand.Blocks {
			if (b.Scope == "device" && b.Target == d.ID) || (b.Scope == "entry" && removedEntries[b.Target]) {
				continue
			}
			blocks = append(blocks, b)
		}
		cand.Blocks = blocks
		maint := cand.Maintenance[:0]
		for _, w := range cand.Maintenance {
			if (w.Scope == "device" && w.Target == d.ID) || (w.Scope == "entry" && removedEntries[w.Target]) {
				continue
			}
			maint = append(maint, w)
		}
		cand.Maintenance = maint
		notifSubs := cand.Notifications.Subscriptions[:0]
		for _, sub := range cand.Notifications.Subscriptions {
			if sub.AccountID == d.ID {
				continue
			}
			notifSubs = append(notifSubs, sub)
		}
		cand.Notifications.Subscriptions = notifSubs
		cand.Devices = append(cand.Devices[:idx], cand.Devices[idx+1:]...)
	case "entry.create":
		e := *cr.Entry
		if d := cand.DeviceByID(e.DeviceID); d != nil && d.IsDomain() {
			return nil, nil, fmt.Errorf("domain-mode devices do not accept legacy port entries")
		}
		if e.ID == "" {
			e.ID = policy.NewBusinessID("entry")
		}
		e.CreatedAt = policy.FormatTime(now)
		e.UpdatedAt = policy.FormatTime(now)
		if e.AllowedSources == nil {
			e.AllowedSources = []string{}
		}
		cand.Entries = append(cand.Entries, e)
	case "entry.update":
		idx := -1
		for i := range cand.Entries {
			if cand.Entries[i].ID == cr.EntryID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("entry %q not found", cr.EntryID)
		}
		cur := cand.Entries[idx]
		next := *cr.Entry
		if d := cand.DeviceByID(next.DeviceID); d != nil && d.IsDomain() {
			return nil, nil, fmt.Errorf("domain-mode devices do not accept legacy port entries")
		}
		next.ID = cur.ID
		next.CreatedAt = cur.CreatedAt
		next.UpdatedAt = policy.FormatTime(now)
		if next.AllowedSources == nil {
			next.AllowedSources = []string{}
		}
		cand.Entries[idx] = next
	case "entry.pause", "entry.resume":
		e := cand.EntryByID(cr.EntryID)
		if e == nil {
			return nil, nil, fmt.Errorf("entry %q not found", cr.EntryID)
		}
		e.Paused = cr.Type == "entry.pause"
		e.UpdatedAt = policy.FormatTime(now)
	case "entry.delete":
		idx := -1
		for i := range cand.Entries {
			if cand.Entries[i].ID == cr.EntryID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("entry %q not found", cr.EntryID)
		}
		e := cand.Entries[idx]
		cand.Entries = append(cand.Entries[:idx], cand.Entries[idx+1:]...)
		// Remove maintenance/blocks tied to the entry.
		blocks := cand.Blocks[:0]
		for _, b := range cand.Blocks {
			if b.Scope == "entry" && b.Target == e.ID {
				continue
			}
			blocks = append(blocks, b)
		}
		cand.Blocks = blocks
		maint := cand.Maintenance[:0]
		for _, w := range cand.Maintenance {
			if w.Scope == "entry" && w.Target == e.ID {
				continue
			}
			maint = append(maint, w)
		}
		cand.Maintenance = maint
	case "group.create":
		g := *cr.Group
		if g.ID == "" {
			g.ID = policy.NewBusinessID("group")
		}
		g.CreatedAt = policy.FormatTime(now)
		g.UpdatedAt = policy.FormatTime(now)
		normalizeGroup(&g)
		cand.Groups = append(cand.Groups, g)
	case "group.update":
		idx := -1
		for i := range cand.Groups {
			if cand.Groups[i].ID == cr.GroupID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("group %q not found", cr.GroupID)
		}
		cur := cand.Groups[idx]
		next := *cr.Group
		next.ID = cur.ID
		next.CreatedAt = cur.CreatedAt
		next.UpdatedAt = policy.FormatTime(now)
		normalizeGroup(&next)
		cand.Groups[idx] = next
	case "group.delete":
		idx := -1
		for i := range cand.Groups {
			if cand.Groups[i].ID == cr.GroupID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("group %q not found", cr.GroupID)
		}
		for _, d := range cand.Devices {
			if d.GroupID == cr.GroupID {
				return nil, nil, fmt.Errorf("group %q still has devices; move or retire them first", cr.GroupID)
			}
		}
		for _, t := range cand.Templates {
			if t.GroupID == cr.GroupID {
				return nil, nil, fmt.Errorf("group %q still has templates", cr.GroupID)
			}
		}
		for _, pl := range cand.PortPools {
			if pl.GroupID == cr.GroupID {
				return nil, nil, fmt.Errorf("group %q still owns port pools", cr.GroupID)
			}
		}
		cand.Groups = append(cand.Groups[:idx], cand.Groups[idx+1:]...)
	case "template.create":
		t := *cr.Template
		if t.ID == "" {
			t.ID = policy.NewBusinessID("tpl")
		}
		if t.Version < 1 {
			t.Version = 1
		}
		t.CreatedAt = policy.FormatTime(now)
		t.UpdatedAt = policy.FormatTime(now)
		normalizeTemplate(&t)
		cand.Templates = append(cand.Templates, t)
	case "template.update":
		idx := -1
		for i := range cand.Templates {
			if cand.Templates[i].ID == cr.TemplateID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("template %q not found", cr.TemplateID)
		}
		cur := cand.Templates[idx]
		next := *cr.Template
		next.ID = cur.ID
		next.CreatedAt = cur.CreatedAt
		next.Version = cur.Version + 1
		next.UpdatedAt = policy.FormatTime(now)
		normalizeTemplate(&next)
		cand.Templates[idx] = next
	case "template.delete":
		idx := tplIndex(cand, cr.TemplateID)
		if idx < 0 {
			return nil, nil, fmt.Errorf("template %q not found", cr.TemplateID)
		}
		cand.Templates = append(cand.Templates[:idx], cand.Templates[idx+1:]...)
	case "template.apply":
		tpl := cand.TemplateByID(cr.TemplateID)
		if tpl == nil {
			return nil, nil, fmt.Errorf("template %q not found", cr.TemplateID)
		}
		for _, id := range cr.DeviceIDs {
			d := cand.DeviceByID(id)
			if d == nil {
				return nil, nil, fmt.Errorf("device %q not found", id)
			}
			if !d.IsDomain() {
				if tpl.SourceCidrs != nil && len(tpl.SourceCidrs) > 0 {
					d.SourceCidrs = append([]string(nil), tpl.SourceCidrs...)
				}
				if tpl.PortPoolID != "" {
					pl := cand.PoolByID(tpl.PortPoolID)
					if pl == nil {
						return nil, nil, fmt.Errorf("template port pool %q not found", tpl.PortPoolID)
					}
					d.PortRanges = append([][2]int(nil), pl.Ranges...)
				}
			}
			if tpl.MaxRules > 0 {
				d.MaxRules = tpl.MaxRules
			}
			if tpl.MaxSessions > 0 {
				d.MaxSessions = tpl.MaxSessions
			}
			if tpl.MaxPending > 0 {
				d.MaxPending = tpl.MaxPending
			}
			if tpl.MaxQueued >= 0 {
				d.MaxQueued = tpl.MaxQueued
			}
			if tpl.BandwidthKbps >= 0 {
				d.BandwidthKbps = tpl.BandwidthKbps
			}
			if tpl.ValidityDays > 0 {
				d.ExpiresAt = policy.FormatTime(now.AddDate(0, 0, tpl.ValidityDays))
			}
			d.UpdatedAt = policy.FormatTime(now)
		}
	case "pool.create":
		pl := *cr.Pool
		if pl.ID == "" {
			pl.ID = policy.NewBusinessID("pool")
		}
		if pl.Ranges == nil {
			pl.Ranges = [][2]int{}
		}
		cand.PortPools = append(cand.PortPools, pl)
	case "pool.update":
		idx := poolIndex(cand, cr.PoolID)
		if idx < 0 {
			return nil, nil, fmt.Errorf("port pool %q not found", cr.PoolID)
		}
		next := *cr.Pool
		next.ID = cand.PortPools[idx].ID
		if next.Ranges == nil {
			next.Ranges = [][2]int{}
		}
		cand.PortPools[idx] = next
	case "pool.delete":
		idx := poolIndex(cand, cr.PoolID)
		if idx < 0 {
			return nil, nil, fmt.Errorf("port pool %q not found", cr.PoolID)
		}
		for _, g := range cand.Groups {
			for _, pid := range g.PortPoolIDs {
				if pid == cr.PoolID {
					return nil, nil, fmt.Errorf("port pool %q is still referenced by group %s", cr.PoolID, g.ID)
				}
			}
		}
		for _, t := range cand.Templates {
			if t.PortPoolID == cr.PoolID {
				return nil, nil, fmt.Errorf("port pool %q is still referenced by template %s", cr.PoolID, t.ID)
			}
		}
		cand.PortPools = append(cand.PortPools[:idx], cand.PortPools[idx+1:]...)
	case "accessSet.create":
		a := *cr.AccessSet
		if a.ID == "" {
			a.ID = policy.NewBusinessID("acl")
		}
		a.CreatedAt = policy.FormatTime(now)
		a.UpdatedAt = policy.FormatTime(now)
		if a.CIDRs == nil {
			a.CIDRs = []string{}
		}
		cand.AccessSets = append(cand.AccessSets, a)
	case "accessSet.update":
		idx := -1
		for i := range cand.AccessSets {
			if cand.AccessSets[i].ID == cr.AccessSetID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("access set %q not found", cr.AccessSetID)
		}
		cur := cand.AccessSets[idx]
		next := *cr.AccessSet
		next.ID = cur.ID
		next.CreatedAt = cur.CreatedAt
		next.UpdatedAt = policy.FormatTime(now)
		if next.CIDRs == nil {
			next.CIDRs = []string{}
		}
		cand.AccessSets[idx] = next
	case "accessSet.delete":
		idx := -1
		for i := range cand.AccessSets {
			if cand.AccessSets[i].ID == cr.AccessSetID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("access set %q not found", cr.AccessSetID)
		}
		cand.AccessSets = append(cand.AccessSets[:idx], cand.AccessSets[idx+1:]...)
	case "block.create":
		b := *cr.Block
		if b.ID == "" {
			b.ID = policy.NewBusinessID("blk")
		}
		if !b.Permanent {
			t, err := policy.ParseTime(b.ExpiresAt)
			if err != nil {
				return nil, nil, fmt.Errorf("block.expiresAt: %v", err)
			}
			if !t.After(now) {
				return nil, nil, fmt.Errorf("block.expiresAt: must be in the future")
			}
		} else if b.ExpiresAt != "" {
			return nil, nil, fmt.Errorf("block.expiresAt: permanent block must not set expiresAt")
		}
		if _, ok := protocol.ParseIPv4Prefix(b.CIDR); !ok {
			return nil, nil, fmt.Errorf("block.cidr: invalid canonical IPv4 CIDR")
		}
		b.CreatedBy = acc.Username
		b.CreatedAt = policy.FormatTime(now)
		cand.Blocks = append(cand.Blocks, b)
	case "block.delete":
		idx := -1
		for i := range cand.Blocks {
			if cand.Blocks[i].ID == cr.BlockID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("block %q not found", cr.BlockID)
		}
		cand.Blocks = append(cand.Blocks[:idx], cand.Blocks[idx+1:]...)
	case "maintenance.create":
		w := *cr.Maintenance
		if end, err := policy.ParseTime(w.EndsAt); err != nil || !end.After(now) {
			return nil, nil, fmt.Errorf("maintenance must end in the future")
		}
		if !w.Drain && w.TimeoutPolicy == "force_close" {
			return nil, nil, fmt.Errorf("force_close requires drain")
		}
		if w.ID == "" {
			w.ID = policy.NewBusinessID("mnt")
		}
		w.CreatedBy = acc.Username
		w.CreatedAt = policy.FormatTime(now)
		if w.Timezone == "" {
			w.Timezone = current.Node.Timezone
		}
		if w.TimeoutPolicy == "" {
			w.TimeoutPolicy = "continue_paused"
		}
		cand.Maintenance = append(cand.Maintenance, w)
	case "maintenance.delete":
		idx := -1
		for i := range cand.Maintenance {
			if cand.Maintenance[i].ID == cr.MaintenanceID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("maintenance window %q not found", cr.MaintenanceID)
		}
		cand.Maintenance = append(cand.Maintenance[:idx], cand.Maintenance[idx+1:]...)
	case "alertRule.update":
		idx := -1
		for i := range cand.AlertRules {
			if cand.AlertRules[i].ID == cr.AlertRuleID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, nil, fmt.Errorf("alert rule %q not found", cr.AlertRuleID)
		}
		next := *cr.AlertRule
		next.ID = cr.AlertRuleID
		next.UpdatedAt = policy.FormatTime(now)
		if next.Channels == nil {
			next.Channels = []string{}
		}
		cand.AlertRules[idx] = next
	case "node.update":
		n := cloneNode(*cr.Node)
		if n.Timezone == "" {
			n.Timezone = current.Node.Timezone
		}
		if n.Domain == "" {
			n.Domain = current.Node.Domain
		}
		cand.Node = n
	case "backup.restore":
		var src *policy.Policy
		var err error
		if cr.BackupID != "" {
			src, err = s.store.LoadBackup(cr.BackupID)
		} else if cr.Version != nil {
			src, err = s.store.LoadVersion(*cr.Version)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("backup source: %v", err)
		}
		cand = sanitizeRestoredPolicy(src, s.store.Revoked(), now)
	case "account.create", "account.update", "account.disable", "account.enable", "account.unlock", "account.issue-activation", "account.delete":
		mut, err := s.buildAccountMutation(acc, cr, current, now)
		if err != nil {
			return nil, nil, err
		}
		return current.Clone(), mut, nil
	default:
		return nil, nil, fmt.Errorf("unsupported change type %q", cr.Type)
	}
	normalizeSlices(cand)
	return cand, nil, nil
}

func normalizeGroup(g *policy.Group) {
	if g.PortPoolIDs == nil {
		g.PortPoolIDs = []string{}
	}
	if g.AllowedSourceCidrs == nil {
		g.AllowedSourceCidrs = []string{}
	}
}

func normalizeTemplate(t *policy.Template) {
	if t.SourceCidrs == nil {
		t.SourceCidrs = []string{}
	}
}

func tplIndex(p *policy.Policy, id string) int {
	for i := range p.Templates {
		if p.Templates[i].ID == id {
			return i
		}
	}
	return -1
}

func poolIndex(p *policy.Policy, id string) int {
	for i := range p.PortPools {
		if p.PortPools[i].ID == id {
			return i
		}
	}
	return -1
}

func normalizeSlices(p *policy.Policy) {
	b, err := jsonMarshalIndent(p)
	if err != nil {
		return
	}
	_ = b
	// Policy.ParsePolicy normalizes all slices through strict decode; instead
	// perform the essential normalization inline for candidate slices added
	// by callers.
	for i := range p.Devices {
		if p.Devices[i].Tags == nil {
			p.Devices[i].Tags = []string{}
		}
		if p.Devices[i].TokenSlots == nil {
			p.Devices[i].TokenSlots = []policy.TokenSlot{}
		}
		if p.Devices[i].SourceCidrs == nil {
			p.Devices[i].SourceCidrs = []string{}
		}
		if p.Devices[i].PortRanges == nil {
			p.Devices[i].PortRanges = [][2]int{}
		}
	}
	for i := range p.Entries {
		if p.Entries[i].AllowedSources == nil {
			p.Entries[i].AllowedSources = []string{}
		}
	}
	if p.Node.ReservedPorts == nil {
		p.Node.ReservedPorts = []int{}
	}
	if p.Blocks == nil {
		p.Blocks = []policy.Block{}
	}
	if p.Maintenance == nil {
		p.Maintenance = []policy.Maintenance{}
	}
	if p.AccessSets == nil {
		p.AccessSets = []policy.AccessSet{}
	}
	if p.Groups == nil {
		p.Groups = []policy.Group{}
	}
	if p.PortPools == nil {
		p.PortPools = []policy.PortPool{}
	}
	if p.Templates == nil {
		p.Templates = []policy.Template{}
	}
	if p.Devices == nil {
		p.Devices = []policy.Device{}
	}
	if p.Entries == nil {
		p.Entries = []policy.Entry{}
	}
	if p.AlertRules == nil {
		p.AlertRules = []policy.AlertRule{}
	}
	if p.Notifications.Channels == nil {
		p.Notifications.Channels = []string{}
	}
	if p.Notifications.Subscriptions == nil {
		p.Notifications.Subscriptions = []policy.NotificationSubscription{}
	}
}

// sanitizeRestoredPolicy filters expired blocks/maintenance and removes
// revoked credentials/retired devices from a restored backup candidate.
func sanitizeRestoredPolicy(src *policy.Policy, revoked policy.RevokedRecord, now time.Time) *policy.Policy {
	p := src.Clone()
	retired := map[string]bool{}
	for _, r := range revoked.RetiredDevices {
		retired[r.InternalID] = true
	}
	revokedHash := map[string]bool{}
	for _, h := range revoked.Hashes {
		revokedHash[h.Hash] = true
	}
	devs := p.Devices[:0]
	for _, d := range p.Devices {
		if retired[d.InternalID] {
			continue
		}
		slots := d.TokenSlots[:0]
		for _, sl := range d.TokenSlots {
			if revokedHash[sl.Hash] {
				continue
			}
			slots = append(slots, sl)
		}
		d.TokenSlots = slots
		devs = append(devs, d)
	}
	p.Devices = devs
	blocks := p.Blocks[:0]
	for _, b := range p.Blocks {
		if !b.Permanent {
			if t, err := policy.ParseTime(b.ExpiresAt); err != nil || !t.After(now) {
				continue
			}
		}
		blocks = append(blocks, b)
	}
	p.Blocks = blocks
	maint := p.Maintenance[:0]
	for _, w := range p.Maintenance {
		if en, err := policy.ParseTime(w.EndsAt); err == nil && en.After(now) {
			maint = append(maint, w)
		}
	}
	p.Maintenance = maint
	normalizeSlices(p)
	return p
}

// ---- diffs ----

func diffStr(dst *[]audit.Diff, field, before, after string) {
	if before == after {
		return
	}
	*dst = append(*dst, audit.Diff{Field: field, Before: before, After: after})
}

func boolStr(b bool) string {
	if b {
		return "启用"
	}
	return "停用"
}

func formatRanges(r [][2]int) string {
	parts := make([]string, len(r))
	for i, x := range r {
		parts[i] = fmt.Sprintf("%d-%d", x[0], x[1])
	}
	return strings.Join(parts, ",")
}

func formatSlots(slots []policy.TokenSlot) string {
	parts := make([]string, len(slots))
	for i, s := range slots {
		parts[i] = s.ID
	}
	return fmt.Sprintf("%d 个槽位 [%s]", len(slots), strings.Join(parts, ","))
}

func slotHashes(slots []policy.TokenSlot) []string {
	out := make([]string, len(slots))
	for i, s := range slots {
		out[i] = s.Hash
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func computeDiff(cur, cand *policy.Policy, accMut *accountMutation, accounts *Accounts) []audit.Diff {
	var d []audit.Diff
	// Node
	diffStr(&d, "node.displayName", cur.Node.DisplayName, cand.Node.DisplayName)
	diffStr(&d, "node.environment", cur.Node.Environment, cand.Node.Environment)
	diffStr(&d, "node.owner", cur.Node.Owner, cand.Node.Owner)
	diffStr(&d, "node.domain", cur.Node.Domain, cand.Node.Domain)
	diffStr(&d, "node.timezone", cur.Node.Timezone, cand.Node.Timezone)
	diffStr(&d, "node.maxSessions", strconv.Itoa(cur.Node.MaxSessions), strconv.Itoa(cand.Node.MaxSessions))
	diffStr(&d, "node.maxPending", strconv.Itoa(cur.Node.MaxPending), strconv.Itoa(cand.Node.MaxPending))
	diffStr(&d, "node.maxQueued", strconv.Itoa(cur.Node.MaxQueued), strconv.Itoa(cand.Node.MaxQueued))
	diffStr(&d, "node.queueTimeoutMs", strconv.Itoa(cur.Node.QueueTimeoutMs), strconv.Itoa(cand.Node.QueueTimeoutMs))
	diffStr(&d, "node.reservedPorts", fmt.Sprint(cur.Node.ReservedPorts), fmt.Sprint(cand.Node.ReservedPorts))
	diffStr(&d, "node.twoPersonApproval", strconv.FormatBool(cur.Node.TwoPersonApproval), strconv.FormatBool(cand.Node.TwoPersonApproval))
	diffStr(&d, "node.retention", fmt.Sprintf("%+v", cur.Node.Retention), fmt.Sprintf("%+v", cand.Node.Retention))

	// Devices keyed by InternalID.
	curDev := map[string]policy.Device{}
	for _, x := range cur.Devices {
		curDev[x.InternalID] = x
	}
	candDev := map[string]policy.Device{}
	for _, x := range cand.Devices {
		candDev[x.InternalID] = x
	}
	for _, id := range orderedKeys(curDev) {
		a := curDev[id]
		b, ok := candDev[id]
		if !ok {
			d = append(d, audit.Diff{Field: "devices." + a.ID, Before: "存在（" + a.DisplayName + "）", After: "已移除"})
			continue
		}
		p := "devices." + a.ID + "."
		diffStr(&d, p+"displayName", a.DisplayName, b.DisplayName)
		diffStr(&d, p+"groupId", a.GroupID, b.GroupID)
		diffStr(&d, p+"owner", a.Owner, b.Owner)
		diffStr(&d, p+"tags", strings.Join(a.Tags, ","), strings.Join(b.Tags, ","))
		diffStr(&d, p+"purpose", a.Purpose, b.Purpose)
		diffStr(&d, p+"enabled", boolStr(a.Enabled), boolStr(b.Enabled))
		diffStr(&d, p+"expiresAt", a.ExpiresAt, b.ExpiresAt)
		diffStr(&d, p+"registeredOnly", strconv.FormatBool(a.RegisteredOnly), strconv.FormatBool(b.RegisteredOnly))
		diffStr(&d, p+"portRanges", formatRanges(a.PortRanges), formatRanges(b.PortRanges))
		diffStr(&d, p+"sourceCidrs", strings.Join(a.SourceCidrs, ","), strings.Join(b.SourceCidrs, ","))
		diffStr(&d, p+"maxRules", strconv.Itoa(a.MaxRules), strconv.Itoa(b.MaxRules))
		diffStr(&d, p+"maxSessions", strconv.Itoa(a.MaxSessions), strconv.Itoa(b.MaxSessions))
		diffStr(&d, p+"maxPending", strconv.Itoa(a.MaxPending), strconv.Itoa(b.MaxPending))
		diffStr(&d, p+"maxQueued", strconv.Itoa(a.MaxQueued), strconv.Itoa(b.MaxQueued))
		diffStr(&d, p+"bandwidthKbps", strconv.Itoa(a.BandwidthKbps), strconv.Itoa(b.BandwidthKbps))
		if !equalStrings(slotHashes(a.TokenSlots), slotHashes(b.TokenSlots)) {
			// Never include credential digests in diffs; only slot labels.
			d = append(d, audit.Diff{Field: p + "tokenSlots", Before: formatSlots(a.TokenSlots), After: formatSlots(b.TokenSlots)})
		}
	}
	for _, id := range orderedKeys(candDev) {
		if _, ok := curDev[id]; !ok {
			b := candDev[id]
			d = append(d, audit.Diff{Field: "devices." + b.ID, Before: "不存在", After: "登记（" + b.DisplayName + "）"})
		}
	}

	// Entries keyed by ID.
	curEnt := map[string]policy.Entry{}
	for _, x := range cur.Entries {
		curEnt[x.ID] = x
	}
	candEnt := map[string]policy.Entry{}
	for _, x := range cand.Entries {
		candEnt[x.ID] = x
	}
	for _, id := range orderedKeys(curEnt) {
		a := curEnt[id]
		b, ok := candEnt[id]
		if !ok {
			d = append(d, audit.Diff{Field: "entries." + a.Name, Before: fmt.Sprintf("%s/%s :%d", a.DeviceID, a.RuleID, a.RemotePort), After: "已释放"})
			continue
		}
		p := "entries." + a.Name + "."
		diffStr(&d, p+"name", a.Name, b.Name)
		diffStr(&d, p+"owner", a.Owner, b.Owner)
		diffStr(&d, p+"binding", a.DeviceID+"/"+a.RuleID, b.DeviceID+"/"+b.RuleID)
		diffStr(&d, p+"remotePort", strconv.Itoa(a.RemotePort), strconv.Itoa(b.RemotePort))
		diffStr(&d, p+"allowedSources", strings.Join(a.AllowedSources, ","), strings.Join(b.AllowedSources, ","))
		diffStr(&d, p+"paused", strconv.FormatBool(a.Paused), strconv.FormatBool(b.Paused))
		diffStr(&d, p+"sessionCap", strconv.Itoa(a.SessionCap), strconv.Itoa(b.SessionCap))
		diffStr(&d, p+"bandwidthCapKbps", strconv.Itoa(a.BandwidthCap), strconv.Itoa(b.BandwidthCap))
		diffStr(&d, p+"expectedMaxSessions", strconv.Itoa(a.ExpectedMaxSessions), strconv.Itoa(b.ExpectedMaxSessions))
		diffStr(&d, p+"expectedIdleTimeoutSec", strconv.Itoa(a.ExpectedIdleTimeoutSec), strconv.Itoa(b.ExpectedIdleTimeoutSec))
		diffStr(&d, p+"expectedBandwidthKbps", strconv.Itoa(a.ExpectedBandwidthKbps), strconv.Itoa(b.ExpectedBandwidthKbps))
		diffStr(&d, p+"expiresAt", a.ExpiresAt, b.ExpiresAt)
		diffStr(&d, p+"notes", a.Notes, b.Notes)
	}
	for _, id := range orderedKeys(candEnt) {
		if _, ok := curEnt[id]; !ok {
			b := candEnt[id]
			d = append(d, audit.Diff{Field: "entries." + b.Name, Before: "不存在", After: fmt.Sprintf("%s/%s :%d", b.DeviceID, b.RuleID, b.RemotePort)})
		}
	}

	// Groups, pools, templates, access sets, blocks, maintenance, alert rules.
	curG := map[string]policy.Group{}
	for _, x := range cur.Groups {
		curG[x.ID] = x
	}
	candG := map[string]policy.Group{}
	for _, x := range cand.Groups {
		candG[x.ID] = x
	}
	for _, id := range orderedKeys(curG) {
		a := curG[id]
		b, ok := candG[id]
		if !ok {
			d = append(d, audit.Diff{Field: "groups." + a.ID, Before: a.Name, After: "已删除"})
			continue
		}
		p := "groups." + a.ID + "."
		diffStr(&d, p+"name", a.Name, b.Name)
		diffStr(&d, p+"description", a.Description, b.Description)
		diffStr(&d, p+"portPoolIds", strings.Join(a.PortPoolIDs, ","), strings.Join(b.PortPoolIDs, ","))
		diffStr(&d, p+"allowedSourceCidrs", strings.Join(a.AllowedSourceCidrs, ","), strings.Join(b.AllowedSourceCidrs, ","))
		diffStr(&d, p+"maxDevices", strconv.Itoa(a.MaxDevices), strconv.Itoa(b.MaxDevices))
		diffStr(&d, p+"maxRulesTotal", strconv.Itoa(a.MaxRulesTotal), strconv.Itoa(b.MaxRulesTotal))
		diffStr(&d, p+"maxSessionsTotal", strconv.Itoa(a.MaxSessionsTotal), strconv.Itoa(b.MaxSessionsTotal))
	}
	for _, id := range orderedKeys(candG) {
		if _, ok := curG[id]; !ok {
			d = append(d, audit.Diff{Field: "groups." + id, Before: "不存在", After: candG[id].Name})
		}
	}
	curP := map[string]policy.PortPool{}
	for _, x := range cur.PortPools {
		curP[x.ID] = x
	}
	candP := map[string]policy.PortPool{}
	for _, x := range cand.PortPools {
		candP[x.ID] = x
	}
	for _, id := range orderedKeys(curP) {
		a := curP[id]
		b, ok := candP[id]
		if !ok {
			d = append(d, audit.Diff{Field: "portPools." + id, Before: a.Name, After: "已删除"})
			continue
		}
		diffStr(&d, "portPools."+id+".name", a.Name, b.Name)
		diffStr(&d, "portPools."+id+".groupId", a.GroupID, b.GroupID)
		diffStr(&d, "portPools."+id+".ranges", formatRanges(a.Ranges), formatRanges(b.Ranges))
	}
	for _, id := range orderedKeys(candP) {
		if _, ok := curP[id]; !ok {
			d = append(d, audit.Diff{Field: "portPools." + id, Before: "不存在", After: candP[id].Name})
		}
	}
	curT := map[string]policy.Template{}
	for _, x := range cur.Templates {
		curT[x.ID] = x
	}
	candT := map[string]policy.Template{}
	for _, x := range cand.Templates {
		candT[x.ID] = x
	}
	for _, id := range orderedKeys(curT) {
		a := curT[id]
		b, ok := candT[id]
		if !ok {
			d = append(d, audit.Diff{Field: "templates." + id, Before: a.Name, After: "已删除"})
			continue
		}
		p := "templates." + id + "."
		diffStr(&d, p+"version", strconv.Itoa(a.Version), strconv.Itoa(b.Version))
		diffStr(&d, p+"name", a.Name, b.Name)
		diffStr(&d, p+"sourceCidrs", strings.Join(a.SourceCidrs, ","), strings.Join(b.SourceCidrs, ","))
		diffStr(&d, p+"portPoolId", a.PortPoolID, b.PortPoolID)
		diffStr(&d, p+"limits", fmt.Sprintf("%d/%d/%d/%d/%d", a.MaxRules, a.MaxSessions, a.MaxPending, a.MaxQueued, a.BandwidthKbps), fmt.Sprintf("%d/%d/%d/%d/%d", b.MaxRules, b.MaxSessions, b.MaxPending, b.MaxQueued, b.BandwidthKbps))
		diffStr(&d, p+"validityDays", strconv.Itoa(a.ValidityDays), strconv.Itoa(b.ValidityDays))
	}
	for _, id := range orderedKeys(candT) {
		if _, ok := curT[id]; !ok {
			d = append(d, audit.Diff{Field: "templates." + id, Before: "不存在", After: candT[id].Name})
		}
	}
	curA := map[string]policy.AccessSet{}
	for _, x := range cur.AccessSets {
		curA[x.ID] = x
	}
	candA := map[string]policy.AccessSet{}
	for _, x := range cand.AccessSets {
		candA[x.ID] = x
	}
	for _, id := range orderedKeys(curA) {
		a := curA[id]
		b, ok := candA[id]
		if !ok {
			d = append(d, audit.Diff{Field: "accessSets." + id, Before: a.Name, After: "已删除"})
			continue
		}
		diffStr(&d, "accessSets."+id+".name", a.Name, b.Name)
		diffStr(&d, "accessSets."+id+".cidrs", strings.Join(a.CIDRs, ","), strings.Join(b.CIDRs, ","))
	}
	for _, id := range orderedKeys(candA) {
		if _, ok := curA[id]; !ok {
			d = append(d, audit.Diff{Field: "accessSets." + id, Before: "不存在", After: candA[id].Name})
		}
	}
	curB := map[string]policy.Block{}
	for _, x := range cur.Blocks {
		curB[x.ID] = x
	}
	candB := map[string]policy.Block{}
	for _, x := range cand.Blocks {
		candB[x.ID] = x
	}
	for _, id := range orderedKeys(curB) {
		a := curB[id]
		b, ok := candB[id]
		if !ok {
			d = append(d, audit.Diff{Field: "blocks." + id, Before: fmt.Sprintf("%s %s %s", a.Scope, a.Target, a.CIDR), After: "已解除"})
			continue
		}
		if a.CIDR != b.CIDR || a.Scope != b.Scope || a.Target != b.Target || a.Permanent != b.Permanent || a.ExpiresAt != b.ExpiresAt {
			d = append(d, audit.Diff{Field: "blocks." + id, Before: fmt.Sprintf("%s %s %s", a.Scope, a.Target, a.CIDR), After: fmt.Sprintf("%s %s %s", b.Scope, b.Target, b.CIDR)})
		}
	}
	for _, id := range orderedKeys(candB) {
		if _, ok := curB[id]; !ok {
			b := candB[id]
			d = append(d, audit.Diff{Field: "blocks." + id, Before: "不存在", After: fmt.Sprintf("%s %s %s", b.Scope, b.Target, b.CIDR)})
		}
	}
	curM := map[string]policy.Maintenance{}
	for _, x := range cur.Maintenance {
		curM[x.ID] = x
	}
	candM := map[string]policy.Maintenance{}
	for _, x := range cand.Maintenance {
		candM[x.ID] = x
	}
	for _, id := range orderedKeys(curM) {
		a := curM[id]
		b, ok := candM[id]
		if !ok {
			d = append(d, audit.Diff{Field: "maintenance." + id, Before: a.Reason, After: "已删除"})
			continue
		}
		if a.Scope != b.Scope || a.Target != b.Target || a.StartsAt != b.StartsAt || a.EndsAt != b.EndsAt || a.TimeoutPolicy != b.TimeoutPolicy {
			d = append(d, audit.Diff{Field: "maintenance." + id, Before: a.StartsAt + "～" + a.EndsAt, After: b.StartsAt + "～" + b.EndsAt})
		}
	}
	for _, id := range orderedKeys(candM) {
		if _, ok := curM[id]; !ok {
			b := candM[id]
			d = append(d, audit.Diff{Field: "maintenance." + id, Before: "不存在", After: b.Reason})
		}
	}
	curR := map[string]policy.AlertRule{}
	for _, x := range cur.AlertRules {
		curR[x.ID] = x
	}
	candR := map[string]policy.AlertRule{}
	for _, x := range cand.AlertRules {
		candR[x.ID] = x
	}
	for _, id := range orderedKeys(curR) {
		a := curR[id]
		b, ok := candR[id]
		if !ok {
			d = append(d, audit.Diff{Field: "alertRules." + id, Before: a.Name, After: "已删除"})
			continue
		}
		p := "alertRules." + id + "."
		diffStr(&d, p+"enabled", strconv.FormatBool(a.Enabled), strconv.FormatBool(b.Enabled))
		diffStr(&d, p+"threshold", strconv.FormatFloat(a.Threshold, 'f', -1, 64), strconv.FormatFloat(b.Threshold, 'f', -1, 64))
		diffStr(&d, p+"severity", a.Severity, b.Severity)
		diffStr(&d, p+"durationSec", strconv.Itoa(a.DurationSec), strconv.Itoa(b.DurationSec))
		diffStr(&d, p+"channels", strings.Join(a.Channels, ","), strings.Join(b.Channels, ","))
	}
	for _, id := range orderedKeys(candR) {
		if _, ok := curR[id]; !ok {
			d = append(d, audit.Diff{Field: "alertRules." + id, Before: "不存在", After: candR[id].Name})
		}
	}
	if accMut != nil {
		d = append(d, accountDiff(accounts, accMut)...)
	}
	return d
}

func accountDiff(accounts *Accounts, mut *accountMutation) []audit.Diff {
	var d []audit.Diff
	var cur Account
	exists := false
	if mut.AccountID != "" {
		cur, exists = accounts.Get(mut.AccountID)
	}
	status := "有效"
	if exists && cur.Disabled {
		status = "禁用"
	}
	if exists && cur.PendingActivation {
		status = "待激活"
	}
	switch mut.Kind {
	case "create":
		username := mut.Username
		role := mut.Role
		if mut.Input != nil {
			if mut.Input.Username != nil {
				username = *mut.Input.Username
			}
			if mut.Input.Role != nil {
				role = *mut.Input.Role
			}
		}
		d = append(d, audit.Diff{Field: "accounts." + username, Before: "不存在", After: "创建角色 " + role + "（待激活）"})
	case "update":
		if mut.Input != nil {
			if mut.Input.DisplayName != nil {
				diffStr(&d, "accounts."+cur.Username+".displayName", cur.DisplayName, *mut.Input.DisplayName)
			}
			if mut.Input.Role != nil {
				diffStr(&d, "accounts."+cur.Username+".role", cur.Role, *mut.Input.Role)
			}
			if mut.Input.Groups != nil {
				diffStr(&d, "accounts."+cur.Username+".groups", strings.Join(cur.Groups, ","), strings.Join(*mut.Input.Groups, ","))
			}
		}
	case "disable":
		d = append(d, audit.Diff{Field: "accounts." + cur.Username + ".status", Before: status, After: "禁用"})
	case "enable":
		d = append(d, audit.Diff{Field: "accounts." + cur.Username + ".status", Before: status, After: "有效"})
	case "unlock":
		d = append(d, audit.Diff{Field: "accounts." + cur.Username + ".lockedUntil", Before: cur.LockedUntil, After: ""})
	case "issue_activation":
		d = append(d, audit.Diff{Field: "accounts." + cur.Username + ".status", Before: status, After: "待激活（新一次性激活码）"})
	case "delete":
		d = append(d, audit.Diff{Field: "accounts." + cur.Username, Before: status, After: "已删除"})
	}
	return d
}

// ---- impact ----

func nativeDeviceEqual(a, b *policy.Device, now time.Time) bool {
	if a == nil || b == nil {
		return false
	}
	ea := a.Enabled
	if a.ExpiresAt != "" {
		if t, err := policy.ParseTime(a.ExpiresAt); err == nil && !t.IsZero() && !now.Before(t) {
			ea = false
		}
	}
	eb := b.Enabled
	if b.ExpiresAt != "" {
		if t, err := policy.ParseTime(b.ExpiresAt); err == nil && !t.IsZero() && !now.Before(t) {
			eb = false
		}
	}
	if a.Mode != b.Mode || ea != eb || a.MaxRules != b.MaxRules || a.MaxSessions != b.MaxSessions || a.MaxPending != b.MaxPending ||
		a.MaxQueued != b.MaxQueued || a.BandwidthKbps != b.BandwidthKbps {
		return false
	}
	if formatRanges(a.PortRanges) != formatRanges(b.PortRanges) || !equalStrings(a.SourceCidrs, b.SourceCidrs) {
		return false
	}
	// Slot order matters for auth? Reconcile compares hashes set; compare sets.
	ha, hb := slotHashes(a.TokenSlots), slotHashes(b.TokenSlots)
	if len(ha) != len(hb) {
		return false
	}
	for _, h := range ha {
		found := false
		for _, x := range hb {
			if x == h {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (s *Server) liveControlByDevice() map[string]int {
	out := map[string]int{}
	if s.app == nil {
		return out
	}
	for _, c := range s.app.ControlSnapshots() {
		if c.Active {
			out[c.DeviceID]++
		}
	}
	return out
}

func (s *Server) computeImpact(cur, cand *policy.Policy, cr *changeRequest, accMut *accountMutation, now time.Time) Impact {
	imp := Impact{
		PortsToReserve: []int{}, PortsToRelease: []int{}, DevicesAffected: []string{},
		EntriesAffected: []string{}, Warnings: []string{}, AuthorizationMissing: []string{},
	}
	controls := s.liveControlByDevice()
	sessions := []sessionInfoLite{}
	if s.app != nil {
		for _, si := range s.app.LiveSessions() {
			sessions = append(sessions, sessionInfoLite{Ref: si.Ref, DeviceID: si.DeviceID, RuleID: si.RuleID, RemotePort: si.RemotePort, State: si.State, PeerIP: si.PeerIP})
		}
	}
	affectedDevices := map[string]bool{}
	// Devices whose native policy/authorization changes.
	for i := range cur.Devices {
		a := &cur.Devices[i]
		b := cand.DeviceByID(a.ID)
		if b == nil || !nativeDeviceEqual(a, b, now) {
			affectedDevices[a.ID] = true
		}
	}
	for i := range cand.Devices {
		b := &cand.Devices[i]
		if cur.DeviceByID(b.ID) == nil {
			affectedDevices[b.ID] = true
		}
	}
	if cr != nil {
		switch {
		case isDeviceConversion(cr, cur):
			if cr.DeviceID != "" && cur.DeviceByID(cr.DeviceID) != nil {
				affectedDevices[cr.DeviceID] = true
				imp.Warnings = append(imp.Warnings, "转换为域名模式将撤销旧入口、旧令牌与旧控制连接，并签发新令牌")
			}
		case cr.Type == "device.unbind":
			if cr.DeviceID != "" && cur.DeviceByID(cr.DeviceID) != nil {
				affectedDevices[cr.DeviceID] = true
				imp.Warnings = append(imp.Warnings, "解除绑定将清除设备 ID 绑定、撤销旧令牌并重新签发，同时断开当前控制连接")
			}
		case isTokenIssueType(cr.Type) && cr.Type != "device.create":
			if cr.DeviceID != "" && cur.DeviceByID(cr.DeviceID) != nil {
				affectedDevices[cr.DeviceID] = true
				imp.Warnings = append(imp.Warnings, "签发新令牌将撤销该设备旧令牌并断开当前控制连接")
			}
		case isDomainPauseType(cr.Type):
			if isDomainResumeType(cr.Type) {
				imp.Warnings = append(imp.Warnings, "恢复规则后将重新允许新的访问连接")
			} else {
				imp.Warnings = append(imp.Warnings, "暂停规则后新连接将被拒绝")
			}
		}
	}
	// Entry changes can revoke/alter rules on the node side without disconnect.
	entryRuleChanged := map[string]bool{} // deviceID/ruleID
	closeQueuedRule := map[string]bool{}
	entryByIDCur := map[string]policy.Entry{}
	for _, e := range cur.Entries {
		entryByIDCur[e.ID] = e
	}
	entryByIDCand := map[string]policy.Entry{}
	for _, e := range cand.Entries {
		entryByIDCand[e.ID] = e
	}
	curPorts := map[int]bool{}
	for _, e := range cur.Entries {
		curPorts[e.RemotePort] = true
	}
	candPorts := map[int]bool{}
	for _, e := range cand.Entries {
		candPorts[e.RemotePort] = true
	}
	for p := range candPorts {
		if !curPorts[p] {
			imp.PortsToReserve = append(imp.PortsToReserve, p)
		}
	}
	for p := range curPorts {
		if !candPorts[p] {
			imp.PortsToRelease = append(imp.PortsToRelease, p)
		}
	}
	sort.Ints(imp.PortsToReserve)
	sort.Ints(imp.PortsToRelease)
	for id, a := range entryByIDCur {
		b, ok := entryByIDCand[id]
		key := a.DeviceID + "/" + a.RuleID
		if !ok {
			imp.EntriesAffected = append(imp.EntriesAffected, a.Name)
			// If device is registered-only, deleting the reservation revokes the
			// listener and sessions; for legacy devices it becomes unregistered.
			d := cand.DeviceByID(a.DeviceID)
			if d == nil || d.RegisteredOnly {
				entryRuleChanged[key] = true
			} else {
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("入口 %s 已释放，但设备 %s 仍允许未登记规则；请收窄设备端口或切换为仅已登记入口", a.Name, a.DeviceID))
			}
			continue
		}
		if a.RemotePort != b.RemotePort || a.DeviceID != b.DeviceID || a.RuleID != b.RuleID {
			imp.EntriesAffected = append(imp.EntriesAffected, a.Name)
			entryRuleChanged[key] = true
			if b.Paused != a.Paused && b.Paused {
				closeQueuedRule[key] = true
			}
		} else if a.Paused != b.Paused {
			imp.EntriesAffected = append(imp.EntriesAffected, a.Name)
			if b.Paused {
				closeQueuedRule[key] = true
			}
		}
		if a.ExpiresAt != b.ExpiresAt {
			imp.EntriesAffected = append(imp.EntriesAffected, a.Name)
		}
	}
	for id, b := range entryByIDCand {
		if _, ok := entryByIDCur[id]; !ok {
			imp.PortsToReserve = append(imp.PortsToReserve, b.RemotePort)
			imp.EntriesAffected = append(imp.EntriesAffected, b.Name)
		}
	}
	// Device switch to RegisteredOnly revokes all unregistered listeners.
	for i := range cur.Devices {
		a := &cur.Devices[i]
		b := cand.DeviceByID(a.ID)
		if b != nil && !a.RegisteredOnly && b.RegisteredOnly {
			for _, sn := range s.appRulesSnapshotFor(a.ID) {
				if entryByIDCandKey(cand, sn.DeviceID, sn.RuleID) == nil {
					entryRuleChanged[sn.DeviceID+"/"+sn.RuleID] = true
					imp.Warnings = append(imp.Warnings, fmt.Sprintf("设备 %s 切换为仅已登记入口后，未登记规则 %s 将被拒绝", a.ID, sn.RuleID))
				}
			}
		}
	}
	// Sessions affected.
	for _, si := range sessions {
		key := si.DeviceID + "/" + si.RuleID
		queued := si.State == "queued"
		pending := si.State == "pending" || si.State == "binding"
		switch {
		case affectedDevices[si.DeviceID]:
			// Control revocation closes listeners/sessions and clears queues.
			if queued {
				imp.QueuedToCancel++
			} else {
				imp.SessionsToClose++
				imp.AffectedSessions++
			}
		case entryRuleChanged[key]:
			if queued || pending {
				imp.QueuedToCancel++
				imp.AffectedSessions++
			} else {
				imp.SessionsToClose++
				imp.AffectedSessions++
			}
		case closeQueuedRule[key] && (queued || pending):
			imp.QueuedToCancel++
			imp.AffectedSessions++
		}
	}
	// Blocks closing existing connections.
	if cr != nil && cr.Type == "block.create" && cr.Block != nil && cr.Block.CloseExisting {
		prefix, _ := protocol.ParseIPv4Prefix(cr.Block.CIDR)
		for _, si := range sessions {
			ip, err := netip.ParseAddr(si.PeerIP)
			if err != nil || !prefix.Contains(ip) {
				continue
			}
			if cr.Block.Scope == "device" && si.DeviceID != cr.Block.Target {
				continue
			}
			if cr.Block.Scope == "entry" {
				e := cand.EntryByID(cr.Block.Target)
				if e == nil || e.DeviceID != si.DeviceID || e.RuleID != si.RuleID {
					continue
				}
			}
			if si.State == "queued" {
				imp.QueuedToCancel++
			} else {
				imp.SessionsToClose++
				imp.AffectedSessions++
			}
		}
	}
	for id := range affectedDevices {
		imp.DevicesAffected = append(imp.DevicesAffected, id)
		if controls[id] > 0 {
			imp.ControlsToClose += controls[id]
		}
	}
	sort.Strings(imp.DevicesAffected)
	sort.Strings(imp.EntriesAffected)
	// Authorization missing/warnings from observed rule mismatches.
	if s.app != nil {
		rules := s.app.RulesSnapshot()
		for _, en := range cand.Entries {
			if en.Paused {
				continue
			}
			var match *ruleLite
			for _, r := range rules {
				if r.DeviceID == en.DeviceID && r.RuleID == en.RuleID {
					cp := ruleLite{DeviceID: r.DeviceID, RuleID: r.RuleID, RemotePort: r.RemotePort, Code: r.Code, BoundPort: r.BoundPort}
					match = &cp
					break
				}
			}
			if match == nil {
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("入口 %s 尚未在设备上同步，等待设备上报规则", en.Name))
				continue
			}
			if match.RemotePort != en.RemotePort {
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("入口 %s 期望端口 %d，设备当前报告端口 %d，需要设备端修改并重新同步", en.Name, en.RemotePort, match.RemotePort))
			}
			if match.Code != "" && match.Code != "OK" {
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("入口 %s 当前设备上报结果 %s", en.Name, match.Code))
			}
		}
	}
	// Verification mode.
	needsDeviceSync := false
	if len(imp.EntriesAffected) > 0 || len(crDeviceChanges(cur, cand, now)) > 0 {
		needsDeviceSync = true
	}
	for _, id := range imp.DevicesAffected {
		_ = id
		needsDeviceSync = true
	}
	if needsDeviceSync {
		imp.Verification = "WAITING_FOR_RULE_SYNC"
	} else {
		imp.Verification = "IMMEDIATE"
	}
	// Approval / confirmation requirements. Two-person approval applies to
	// changes once it is enabled in the current effective policy.
	if cur != nil && cur.Node.TwoPersonApproval {
		imp.RequiresApproval = true
	}
	// Confirmation hints.
	if cr != nil {
		switch cr.Type {
		case "device.disable", "device.retire", "device.move":
			imp.ConfirmType = "objectName"
			imp.ConfirmHint = cr.DeviceID
		case "node.update":
			imp.ConfirmType = "objectName"
			imp.ConfirmHint = cur.Node.DisplayName
		case "template.apply":
			if len(cr.DeviceIDs) > 1 {
				imp.ConfirmType = "count"
				imp.ConfirmHint = strconv.Itoa(len(cr.DeviceIDs))
			}
		case "backup.restore":
			imp.ConfirmType = "objectName"
			if cr.BackupID != "" {
				imp.ConfirmHint = cr.BackupID
			} else if cr.Version != nil {
				imp.ConfirmHint = fmt.Sprintf("v%d", *cr.Version)
			}
		}
	}
	imp.RequiresReauth = requiresReauthChange(cr, cand, cur, accMut)
	if imp.Warnings == nil {
		imp.Warnings = []string{}
	}
	if imp.DevicesAffected == nil {
		imp.DevicesAffected = []string{}
	}
	if imp.EntriesAffected == nil {
		imp.EntriesAffected = []string{}
	}
	return imp
}

func entryByIDCandKey(p *policy.Policy, deviceID, ruleID string) *policy.Entry {
	for i := range p.Entries {
		if p.Entries[i].DeviceID == deviceID && p.Entries[i].RuleID == ruleID {
			return &p.Entries[i]
		}
	}
	return nil
}

func isSensitiveType(cr *changeRequest, cand, cur *policy.Policy) bool {
	if cr == nil {
		return false
	}
	switch cr.Type {
	case "device.disable", "device.retire", "device.move", "device.credentials.remove",
		"entry.delete", "node.update", "backup.restore", "template.apply",
		"account.update", "account.disable", "account.delete", "account.issue-activation":
		return true
	}
	if cr.Type == "block.create" && cr.Block != nil {
		if cr.Block.Permanent || cr.Block.Scope == "node" {
			return true
		}
	}
	return false
}

func requiresReauthChange(cr *changeRequest, cand, cur *policy.Policy, accMut *accountMutation) bool {
	if cr != nil && cr.Maintenance != nil && cr.Maintenance.TimeoutPolicy == "force_close" {
		return true
	}
	if cr == nil {
		return false
	}
	switch cr.Type {
	case "device.disable", "device.retire", "device.move", "device.credentials.remove",
		"entry.delete", "node.update", "backup.restore",
		"account.create", "account.update", "account.disable", "account.delete", "account.issue-activation":
		return true
	case "block.create":
		if cr.Block != nil {
			if cr.Block.Permanent || cr.Block.Scope == "node" {
				return true
			}
			if p, ok := protocol.ParseIPv4Prefix(cr.Block.CIDR); ok && p.Bits() < 32 {
				return true
			}
		}
	case "device.update":
		// Loosening sources or ports needs recent re-authentication.
		if cur != nil && cr.DeviceID != "" {
			old := cur.DeviceByID(cr.DeviceID)
			if old != nil && cr.Device != nil {
				if len(cr.Device.SourceCidrs) != len(old.SourceCidrs) || !equalStrings(cr.Device.SourceCidrs, old.SourceCidrs) || formatRanges(cr.Device.PortRanges) != formatRanges(old.PortRanges) {
					return true
				}
			}
		}
	case "entry.update":
		if cur != nil && cr.EntryID != "" {
			old := cur.EntryByID(cr.EntryID)
			if old != nil && cr.Entry != nil {
				if !equalStrings(old.AllowedSources, cr.Entry.AllowedSources) || old.RemotePort != cr.Entry.RemotePort {
					return true
				}
			}
		}
	case "entry.pause":
		// Stopping new access is an operational risk action; require reauth?
		// It is not in the sensitive list of section 8.2, keep false.
		return false
	}
	return false
}

func crDeviceChanges(cur, cand *policy.Policy, now time.Time) []string {
	var out []string
	for i := range cur.Devices {
		a := &cur.Devices[i]
		b := cand.DeviceByID(a.ID)
		if b == nil || !nativeDeviceEqual(a, b, now) {
			out = append(out, a.ID)
		}
	}
	for i := range cand.Devices {
		b := &cand.Devices[i]
		if cur.DeviceByID(b.ID) == nil {
			out = append(out, b.ID)
		}
	}
	return out
}

type sessionInfoLite struct {
	Ref        string
	DeviceID   string
	RuleID     string
	RemotePort int
	State      string
	PeerIP     string
}

type ruleLite struct {
	DeviceID   string
	RuleID     string
	RemotePort int
	Code       string
	BoundPort  *int
}

func (s *Server) appRulesSnapshotFor(deviceID string) []ruleLite {
	if s.app == nil {
		return nil
	}
	var out []ruleLite
	for _, r := range s.app.RulesSnapshot() {
		if r.DeviceID == deviceID {
			out = append(out, ruleLite{DeviceID: r.DeviceID, RuleID: r.RuleID, RemotePort: r.RemotePort, Code: r.Code, BoundPort: r.BoundPort})
		}
	}
	return out
}

func (s *Server) stateHashFor(now time.Time) string {
	var b strings.Builder
	if s.app != nil {
		for _, c := range s.app.ControlSnapshots() {
			if c.Active {
				b.WriteString(c.DeviceID)
				b.WriteString("|")
				b.WriteString(c.ControlID)
				b.WriteString("|")
				b.WriteString(c.TokenHash)
				b.WriteString("\n")
			}
		}
	}
	b.WriteString(fmt.Sprintf("policy:%d\n", s.store.Version()))
	return hashHex(b.String())
}

func (s *Server) policyTargetSummary(cr *changeRequest) (string, int) {
	if cr == nil {
		return "", 1
	}
	switch {
	case cr.DeviceID != "":
		return "device:" + cr.DeviceID, 1
	case cr.EntryID != "":
		return "entry:" + cr.EntryID, 1
	case cr.GroupID != "":
		return "group:" + cr.GroupID, 1
	case cr.TemplateID != "":
		return "template:" + cr.TemplateID, len(cr.DeviceIDs) + 1
	case cr.PoolID != "":
		return "pool:" + cr.PoolID, 1
	case cr.AccessSetID != "":
		return "accessSet:" + cr.AccessSetID, 1
	case cr.BlockID != "":
		return "block:" + cr.BlockID, 1
	case cr.MaintenanceID != "":
		return "maintenance:" + cr.MaintenanceID, 1
	case cr.AlertRuleID != "":
		return "alertRule:" + cr.AlertRuleID, 1
	case cr.AccountID != "":
		return "account:" + cr.AccountID, 1
	case cr.BackupID != "":
		return "backup:" + cr.BackupID, 1
	case cr.Type == "device.create":
		if cr.Device != nil {
			return "device:" + cr.Device.ID, 1
		}
	case cr.Type == "entry.create":
		if cr.Entry != nil {
			return "entry:" + cr.Entry.Name, 1
		}
	case cr.Type == "account.create":
		if cr.Account != nil && cr.Account.Username != nil {
			return "account:" + *cr.Account.Username, 1
		}
	}
	return cr.Type, 1
}

// telemetryRulesFromPolicy converts policy alert rules for the collector.
func telemetryRulesFromPolicy(p *policy.Policy) []telemetry.Rule {
	out := make([]telemetry.Rule, len(p.AlertRules))
	for i, r := range p.AlertRules {
		out[i] = telemetry.Rule{
			ID: r.ID, Name: r.Name, Metric: r.Metric, Enabled: r.Enabled, Severity: r.Severity,
			Scope: r.Scope, Target: r.Target, Threshold: r.Threshold, DurationSec: r.DurationSec,
			RecoverySec: r.RecoverySec, Channels: append([]string(nil), r.Channels...),
		}
	}
	return out
}
