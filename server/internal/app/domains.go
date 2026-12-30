package app

import (
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"time"

	"yeebox/server/internal/device"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/session"
)

// DomainStore is the persistent label/binding registry used by domain mode.
// policy.Store implements it; tests may use a store or the in-memory fallback.
type DomainStore interface {
	ClaimDomain(internalID, ruleID, requested string, now time.Time) (string, error)
	CurrentDomain(internalID, ruleID string) (policy.DomainRule, bool, error)
	SetDomainPaused(internalID, ruleID string, paused bool) error
	DomainPaused(internalID, ruleID string) bool
	DomainSuffix() string
	DomainsForInternal(internalID string) ([]policy.DomainRule, error)
	AllDomains() ([]policy.DomainRule, error)
	BindDevice(internalID, deviceID string, now time.Time) error
	BindingByInternal(internalID string) (policy.Binding, bool, error)
	BindingByDeviceID(deviceID string) (policy.Binding, bool, error)
	UpdateLastReportedBatch(updates map[string]time.Time) error
}

type authorizedDomainBinder interface {
	BindDeviceAuthorized(internalID, deviceID, tokenHash string, now time.Time) error
}

type domainOwner struct {
	InternalID string
	RuleID     string
	Current    bool
}

// SetDomainStore installs the SQLite-backed domain registry. Passing nil
// restores the in-memory fallback (useful in unit tests).
func (a *App) SetDomainStore(s DomainStore) {
	a.domainMu.Lock()
	a.domains = s
	a.domainMu.Unlock()
	if s != nil {
		if rows, err := s.AllDomains(); err == nil {
			a.ownerMu.Lock()
			if a.domainOwners == nil {
				a.domainOwners = make(map[string]domainOwner)
			}
			for _, d := range rows {
				a.domainOwners[d.Label] = domainOwner{InternalID: d.InternalID, RuleID: d.RuleID, Current: d.IsCurrent}
			}
			a.ownerMu.Unlock()
		}
	}
}

func (a *App) setDomainOwner(label, internalID, ruleID string) {
	if label == "" {
		return
	}
	a.ownerMu.Lock()
	if a.domainOwners == nil {
		a.domainOwners = make(map[string]domainOwner)
	}
	a.domainOwners[label] = domainOwner{InternalID: internalID, RuleID: ruleID, Current: true}
	a.ownerMu.Unlock()
}

func (a *App) setDomainOwnerHistorical(label string) {
	if label == "" {
		return
	}
	a.ownerMu.Lock()
	if o, ok := a.domainOwners[label]; ok {
		o.Current = false
		a.domainOwners[label] = o
	}
	a.ownerMu.Unlock()
}

func (a *App) domainOwnerCurrent(label string) bool {
	a.ownerMu.RLock()
	o, ok := a.domainOwners[label]
	a.ownerMu.RUnlock()
	return ok && o.Current
}

// ClearDomainOwnersForInternal invalidates current ownership markers when a
// device is retired, so old addresses stop routing to a missing device.
func (a *App) ClearDomainOwnersForInternal(internalID string) {
	a.ownerMu.Lock()
	for k, o := range a.domainOwners {
		if o.InternalID == internalID {
			o.Current = false
			a.domainOwners[k] = o
		}
	}
	a.ownerMu.Unlock()
}

func (a *App) domainRegistry() DomainStore {
	a.domainMu.RLock()
	s := a.domains
	a.domainMu.RUnlock()
	if s != nil {
		return s
	}
	return a.memDomains
}

// DomainSuffix returns the configured public domain suffix.
func (a *App) DomainSuffix() string {
	s := strings.ToLower(strings.TrimSpace(a.domainRegistry().DomainSuffix()))
	s = strings.TrimPrefix(s, ".")
	if s == "" {
		return policy.DefaultDomainSuffix
	}
	return s
}

func domainPauseKey(internalID, ruleID string) string {
	return internalID + "\x00" + ruleID
}

func (a *App) setDomainPausedCache(internalID, ruleID string, paused bool) {
	a.pauseMu.Lock()
	if a.domainPaused == nil {
		a.domainPaused = make(map[string]bool)
	}
	a.domainPaused[domainPauseKey(internalID, ruleID)] = paused
	a.pauseMu.Unlock()
}

func (a *App) domainPausedCached(internalID, ruleID string) bool {
	a.pauseMu.RLock()
	p := a.domainPaused[domainPauseKey(internalID, ruleID)]
	a.pauseMu.RUnlock()
	return p
}

// SetDomainPaused stores the administrator pause flag for a domain rule and
// immediately affects new admissions without querying SQLite on the data path.
func (a *App) SetDomainPaused(internalID, ruleID string, paused bool) error {
	if err := a.domainRegistry().SetDomainPaused(internalID, ruleID, paused); err != nil {
		return err
	}
	a.setDomainPausedCache(internalID, ruleID, paused)
	return nil
}

// AllowDomainConnection implements Session's DomainAdmissionHook. Visitor IP
// and CIDR checks are intentionally skipped; device state, expiry, maintenance
// and the administrator rule pause flag remain enforced.
func (a *App) AllowDomainConnection(deviceID, ruleID string) (bool, string) {
	internalID := ""
	if cfg := a.cfg.Load(); cfg != nil {
		if d, ok := cfg.Device(deviceID); ok {
			internalID = d.InternalID
		}
	}
	eng := a.engine.Load()
	if internalID == "" && eng != nil {
		if d, ok := eng.Device(deviceID); ok {
			internalID = d.InternalID
		}
	}
	paused := false
	if internalID != "" {
		paused = a.domainPausedCached(internalID, ruleID)
	}
	if eng != nil {
		return eng.CheckDomainAdmission(deviceID, ruleID, paused, a.now())
	}
	if paused {
		return false, "RULE_PAUSED"
	}
	return true, ""
}

type domainRoute struct {
	Host        string
	ControlID   string
	DeviceID    string
	InternalID  string
	RuleID      string
	Gen         uint32
	Instance    uint64
	ServiceType string
	Label       string
	TLSName     string
	Control     *device.Control
	Rule        *session.Rule
	Paused      bool

	httpProxy *domainHTTPProxy
}

func (a *App) addDomainRoute(host string, r *domainRoute) {
	if host == "" || r == nil {
		return
	}
	if r.ServiceType != "tcp" && r.httpProxy == nil {
		r.httpProxy = newDomainHTTPProxy(a, r)
	}
	key := strings.ToLower(host)
	var replaced *domainRoute
	a.routeMu.Lock()
	replaced = a.routes[key]
	a.routes[key] = r
	a.routeMu.Unlock()
	if replaced != nil && replaced != r && replaced.httpProxy != nil {
		replaced.httpProxy.CloseIdle()
	}
}

// removeDomainRoute removes only the route owned by the given control/rule/gen
// and (when non-zero) runtime instance, so delayed cleanup from an old
// generation can never detach a newer route.
func (a *App) removeDomainRoute(host, controlID, ruleID string, gen uint32, instance uint64) {
	host = strings.ToLower(host)
	var removed *domainRoute
	a.routeMu.Lock()
	cur := a.routes[host]
	if cur != nil &&
		(controlID == "" || cur.ControlID == controlID) &&
		(ruleID == "" || cur.RuleID == ruleID) &&
		(gen == 0 || cur.Gen == gen) &&
		(instance == 0 || cur.Instance == instance) {
		removed = cur
		delete(a.routes, host)
	}
	a.routeMu.Unlock()
	if removed != nil && removed.httpProxy != nil {
		removed.httpProxy.CloseIdle()
	}
}

func (a *App) removeRoutesByControl(controlID string) {
	var removed []*domainRoute
	a.routeMu.Lock()
	for host, r := range a.routes {
		if r.ControlID == controlID {
			removed = append(removed, r)
			delete(a.routes, host)
		}
	}
	a.routeMu.Unlock()
	for _, r := range removed {
		if r.httpProxy != nil {
			r.httpProxy.CloseIdle()
		}
	}
}

// closeDomainProxyIdleConnections releases idle pooled HTTP origin connections
// (and therefore their tunnel sessions) during graceful shutdown without
// interrupting in-flight requests.
func (a *App) closeDomainProxyIdleConnections() {
	a.routeMu.RLock()
	routes := make([]*domainRoute, 0, len(a.routes))
	for _, r := range a.routes {
		routes = append(routes, r)
	}
	a.routeMu.RUnlock()
	for _, r := range routes {
		if r.httpProxy != nil {
			r.httpProxy.CloseIdle()
		}
	}
}

func (a *App) lookupDomainRoute(host string) *domainRoute {
	host = strings.ToLower(host)
	a.routeMu.RLock()
	r := a.routes[host]
	a.routeMu.RUnlock()
	return r
}

// DeviceBinding returns the persistent binding for a policy device.
func (a *App) DeviceBinding(internalID string) (policy.Binding, bool, error) {
	return a.domainRegistry().BindingByInternal(internalID)
}

// DeviceDomains returns all label rows for one policy device.
func (a *App) DeviceDomains(internalID string) ([]policy.DomainRule, error) {
	return a.domainRegistry().DomainsForInternal(internalID)
}

// AllDeviceDomains returns all persisted domain label rows.
func (a *App) AllDeviceDomains() ([]policy.DomainRule, error) {
	return a.domainRegistry().AllDomains()
}

// LastReported returns the latest heartbeat timestamp known in memory or DB.
func (a *App) LastReported(internalID string) (time.Time, bool) {
	return a.devices.LastReported(internalID)
}

// DomainRules returns runtime domain route snapshots for admin views.
func (a *App) DomainRoutes() []domainRoute {
	a.routeMu.RLock()
	defer a.routeMu.RUnlock()
	out := make([]domainRoute, 0, len(a.routes))
	for _, r := range a.routes {
		out = append(out, *r)
	}
	return out
}

// --- in-memory fallback registry ---

type memoryDomainStore struct {
	mu       sync.Mutex
	labels   map[string]*policy.DomainRule
	bindings map[string]policy.Binding
	byDevice map[string]string
}

func newMemoryDomainStore() *memoryDomainStore {
	return &memoryDomainStore{
		labels:   map[string]*policy.DomainRule{},
		bindings: map[string]policy.Binding{},
		byDevice: map[string]string{},
	}
}

func memRandomLabel() (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, 12)
	for i := range b {
		out[i] = alphabet[int(b[i])&31]
	}
	return string(out), nil
}

func (m *memoryDomainStore) ClaimDomain(internalID, ruleID, requested string, now time.Time) (string, error) {
	candidate, err := policy.NormalizeDomainInput(requested)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	findCurrent := func() *policy.DomainRule {
		for _, d := range m.labels {
			if d.InternalID == internalID && d.RuleID == ruleID && d.IsCurrent {
				return d
			}
		}
		return nil
	}
	cur := findCurrent()
	ts := now.UTC().Format(time.RFC3339)
	if candidate == "" {
		if cur != nil {
			return cur.Label, nil
		}
		for i := 0; i < 24; i++ {
			lab, err := memRandomLabel()
			if err != nil {
				return "", policy.ErrDomainAllocFail
			}
			if _, exists := m.labels[lab]; exists {
				continue
			}
			m.labels[lab] = &policy.DomainRule{Label: lab, InternalID: internalID, RuleID: ruleID, IsCurrent: true, CreatedAt: ts}
			return lab, nil
		}
		return "", policy.ErrDomainAllocFail
	}
	if cur != nil && cur.Label == candidate {
		return candidate, nil
	}
	if owner, ok := m.labels[candidate]; ok && (owner.InternalID != internalID || owner.RuleID != ruleID) {
		return "", policy.ErrDomainInUse
	}
	paused := false
	if cur != nil {
		paused = cur.Paused
		cur.IsCurrent = false
	}
	if owner, ok := m.labels[candidate]; ok {
		owner.IsCurrent = true
		owner.Paused = paused
		return candidate, nil
	}
	m.labels[candidate] = &policy.DomainRule{Label: candidate, InternalID: internalID, RuleID: ruleID, IsCurrent: true, Paused: paused, CreatedAt: ts}
	return candidate, nil
}

func (m *memoryDomainStore) CurrentDomain(internalID, ruleID string) (policy.DomainRule, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.labels {
		if d.InternalID == internalID && d.RuleID == ruleID && d.IsCurrent {
			return *d, true, nil
		}
	}
	return policy.DomainRule{}, false, nil
}

func (m *memoryDomainStore) SetDomainPaused(internalID, ruleID string, paused bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.labels {
		if d.InternalID == internalID && d.RuleID == ruleID && d.IsCurrent {
			d.Paused = paused
			return nil
		}
	}
	return errors.New("domain rule not found")
}

func (m *memoryDomainStore) DomainPaused(internalID, ruleID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.labels {
		if d.InternalID == internalID && d.RuleID == ruleID && d.IsCurrent {
			return d.Paused
		}
	}
	return false
}

func (m *memoryDomainStore) DomainSuffix() string { return policy.DefaultDomainSuffix }

func (m *memoryDomainStore) DomainsForInternal(internalID string) ([]policy.DomainRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []policy.DomainRule{}
	for _, d := range m.labels {
		if d.InternalID == internalID {
			out = append(out, *d)
		}
	}
	return out, nil
}

func (m *memoryDomainStore) AllDomains() ([]policy.DomainRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []policy.DomainRule{}
	for _, d := range m.labels {
		out = append(out, *d)
	}
	return out, nil
}

func (m *memoryDomainStore) BindDevice(internalID, deviceID string, now time.Time) error {
	if internalID == "" || !protocol.ValidDomainDeviceID(deviceID) {
		return policy.ErrDomainInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := now.UTC().Format(time.RFC3339)
	if b, ok := m.bindings[internalID]; ok {
		if b.DeviceID != deviceID {
			return policy.ErrBindingConflict
		}
		b.LastReportedAt = ts
		m.bindings[internalID] = b
		return nil
	}
	if _, ok := m.byDevice[deviceID]; ok {
		return policy.ErrDeviceIDInUse
	}
	m.bindings[internalID] = policy.Binding{InternalID: internalID, DeviceID: deviceID, BoundAt: ts, LastReportedAt: ts}
	m.byDevice[deviceID] = internalID
	return nil
}

func (m *memoryDomainStore) BindingByInternal(internalID string) (policy.Binding, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.bindings[internalID]
	return b, ok, nil
}

func (m *memoryDomainStore) BindingByDeviceID(deviceID string) (policy.Binding, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if internalID, ok := m.byDevice[deviceID]; ok {
		b, ok := m.bindings[internalID]
		return b, ok, nil
	}
	return policy.Binding{}, false, nil
}

func (m *memoryDomainStore) UpdateLastReportedBatch(updates map[string]time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, at := range updates {
		if b, ok := m.bindings[id]; ok {
			b.LastReportedAt = at.UTC().Format(time.RFC3339)
			m.bindings[id] = b
		}
	}
	return nil
}
