// Package session implements tunnel session admission, short queueing, ticket
// pairing, quota accounting and lifecycle management. Data forwarding itself
// lives in the relay package; this package owns the session state machine
// queued -> pending -> binding -> active -> closing -> closed.
package session

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"yeebox/server/internal/protocol"
	"yeebox/server/internal/relay"
)

const (
	// DefaultPairTimeout is the hard accept->READY budget.
	DefaultPairTimeout = 20 * time.Second
	// DefaultBindReadyTimeout is the BIND->READY budget.
	DefaultBindReadyTimeout = 2 * time.Second
	// DefaultWriteTimeout is the relay per-write timeout.
	DefaultWriteTimeout = 15 * time.Second
	// DefaultDrainTimeout is the post-both-FIN drain budget.
	DefaultDrainTimeout = 5 * time.Second
	// DefaultIdleTimeout is a fallback rule idle timeout.
	DefaultIdleTimeout = 300 * time.Second
)

// Control is the subset of a device control connection needed by sessions.
type Control interface {
	ControlID() string
	DeviceID() string
	Limits() protocol.Limits
	// Active reports whether the control generation is current and not
	// closing.
	Active() bool
	// AdmissionAllowed reports whether the control is active and heartbeats
	// are healthy (not paused).
	AdmissionAllowed() bool
	// EnqueueOpen tries to enqueue a normal-priority OPEN frame. It must not
	// block.
	EnqueueOpen(*protocol.Open) bool
	// EnqueueCancel enqueues a critical CANCEL frame. It must not block.
	EnqueueCancel(sessionID, code string) bool
}

// NodeLimits are the node-wide admission limits read from the live config.
type NodeLimits struct {
	MaxSessions    int
	MaxPending     int
	MaxQueued      int
	QueueTimeoutMs int
}

// LimitsProvider supplies the current node limits (config reload may change
// them).
type LimitsProvider interface {
	NodeLimits() NodeLimits
}

// LimitsProviderFunc adapts a function to LimitsProvider.
type LimitsProviderFunc func() NodeLimits

// NodeLimits implements LimitsProvider.
func (f LimitsProviderFunc) NodeLimits() NodeLimits { return f() }

// AdmissionHook lets the managed policy layer reject new public connections
// and pair completions (node/entry pause, maintenance windows, blocks, entry
// source narrowing). Implementations must be non-blocking and must not call
// back into the session manager.
type AdmissionHook interface {
	AllowConnection(deviceID, ruleID string, port int, peer netip.Addr) (allowed bool, code string)
}

// DomainAdmissionHook is optionally implemented by AdmissionHook for domain
// rules, which ignore visitor IP/CIDR restrictions while retaining device,
// maintenance, pause and quota checks.
type DomainAdmissionHook interface {
	AllowDomainConnection(deviceID, ruleID string) (allowed bool, code string)
}

// SessionInfo is a point-in-time view of one queued connection or live session
// for the management console. Peer addresses are returned raw; the admin layer
// masks them according to permission.
type SessionInfo struct {
	Ref           string    `json:"ref"`
	ID            string    `json:"id"`
	Kind          string    `json:"kind"` // "session" or "queued"
	State         string    `json:"state"`
	DeviceID      string    `json:"deviceId"`
	RuleID        string    `json:"ruleId"`
	ControlID     string    `json:"controlId"`
	Gen           uint32    `json:"gen"`
	RemotePort    int       `json:"remotePort"`
	PeerIP        string    `json:"peerIp"`
	PeerPort      int       `json:"peerPort"`
	AcceptedAt    time.Time `json:"acceptedAt"`
	BindAt        time.Time `json:"bindAt"`
	ReadyAt       time.Time `json:"readyAt"`
	QueueDeadline time.Time `json:"queueDeadline"`
	BindDeadline  time.Time `json:"bindDeadline"`
	BytesUp       int64     `json:"bytesUp"`
	BytesDown     int64     `json:"bytesDown"`
	Announced     bool      `json:"announced"`
	QueuePosition int       `json:"queuePosition,omitempty"`
}

// HistoryEntry is a closed/queued-cancelled connection record.
type HistoryEntry struct {
	Ref          string    `json:"ref"`
	ID           string    `json:"id"`
	DeviceID     string    `json:"deviceId"`
	RuleID       string    `json:"ruleId"`
	ControlID    string    `json:"controlId"`
	Gen          uint32    `json:"gen"`
	RemotePort   int       `json:"remotePort"`
	PeerIP       string    `json:"peerIp"`
	PeerPort     int       `json:"peerPort"`
	AcceptedAt   time.Time `json:"acceptedAt"`
	BindAt       time.Time `json:"bindAt,omitempty"`
	ReadyAt      time.Time `json:"readyAt,omitempty"`
	ClosedAt     time.Time `json:"closedAt"`
	StateAtClose string    `json:"stateAtClose"`
	Code         string    `json:"code"`
	BytesUp      int64     `json:"bytesUp"`
	BytesDown    int64     `json:"bytesDown"`
	QueueMs      int64     `json:"queueMs"`
	PairMs       int64     `json:"pairMs"`
	DurationMs   int64     `json:"durationMs"`
}

const maxHistoryEntries = 2000

type managerOptions struct {
	PairTimeout      time.Duration
	BindReadyTimeout time.Duration
	WriteTimeout     time.Duration
	DrainTimeout     time.Duration
	Now              func() time.Time
	Logger           *slog.Logger
}

// Options configures a Manager.
type Options struct {
	PairTimeout      time.Duration
	BindReadyTimeout time.Duration
	WriteTimeout     time.Duration
	DrainTimeout     time.Duration
	Now              func() time.Time
	Logger           *slog.Logger
}

// SessionState is the unified session state.
type SessionState int

const (
	StateQueued SessionState = iota
	StatePending
	StateBinding
	StateActive
	StateClosing
	StateClosed
)

func (s SessionState) String() string {
	switch s {
	case StateQueued:
		return "queued"
	case StatePending:
		return "pending"
	case StateBinding:
		return "binding"
	case StateActive:
		return "active"
	case StateClosing:
		return "closing"
	case StateClosed:
		return "closed"
	}
	return "unknown"
}

// Counters are cumulative per control generation.
type Counters struct {
	QueueTimeouts uint64
	QuotaDrops    uint64
	ACLDrops      uint64
	PairTimeouts  uint64
}

// StatsSnapshot is the per-device data sent in STATS.
type StatsSnapshot struct {
	Queued   int
	Pending  int
	Active   int
	Counters Counters
}

type devStats struct {
	queued        int
	pending       int // pending + binding (holds a pending slot)
	active        int
	queueTimeouts uint64
	quotaDrops    uint64
	aclDrops      uint64
	pairTimeouts  uint64
}

// RuleParams describes one active rule instance.
type RuleParams struct {
	Control        Control
	DeviceID       string
	RuleID         string
	Gen            uint32
	RemotePort     int
	AllowedSources []netip.Prefix
	MaxSessions    int
	IdleTimeoutSec int
	BandwidthKbps  int

	Domain      bool
	ServiceType string
	Label       string
	FullHost    string
	TLSName     string
}

// Rule is one live rule instance owned by a control generation. Its queues and
// quota counts are guarded by the Manager mutex; immutable metadata may be read
// from any goroutine.
type Rule struct {
	mgr          *Manager
	instance     uint64
	control      Control
	deviceID     string
	ruleID       string
	gen          uint32
	remotePort   int
	allowed      []netip.Prefix
	maxSessions  int
	idleTimeout  time.Duration
	deviceBucket *relay.Bucket
	ruleBucket   *relay.Bucket

	domain      bool
	serviceType string
	label       string
	fullHost    string
	tlsName     string

	closed       bool // guarded by mgr.mu
	closedAtomic atomic.Bool
	sessions     int // guarded by mgr.mu
	queue        []*queueEntry
}

// SetCaps updates current and future relays without replenishing the bucket.
func (r *Rule) SetCaps(maxSessions, bandwidth int) {
	r.mgr.mu.Lock()
	defer r.mgr.mu.Unlock()
	r.maxSessions = maxSessions
	r.ruleBucket.SetRate(bandwidth)
}

// Alive reports whether the rule instance has not been revoked.
func (r *Rule) Alive() bool { return !r.closedAtomic.Load() }

// Control returns the control connection this rule belongs to.
func (r *Rule) Control() Control { return r.control }

// DeviceID returns the owning device id.
func (r *Rule) DeviceID() string { return r.deviceID }

// RuleID returns the rule id (stable across generations).
func (r *Rule) RuleID() string { return r.ruleID }

// Gen returns the rule generation.
func (r *Rule) Gen() uint32 { return r.gen }

// RemotePort returns the authorized public TCP port (0 for domain rules).
func (r *Rule) RemotePort() int { return r.remotePort }

// Instance returns the unique runtime instance id.
func (r *Rule) Instance() uint64 { return r.instance }

// IsDomain reports whether this is a domain-mode rule.
func (r *Rule) IsDomain() bool { return r.domain }

// ServiceType returns http/https/tcp for domain rules.
func (r *Rule) ServiceType() string { return r.serviceType }

// Label returns the normalized subdomain label for domain rules.
func (r *Rule) Label() string { return r.label }

// FullHost returns the full public hostname for domain rules.
func (r *Rule) FullHost() string { return r.fullHost }

// TLSName returns the upstream certificate verification name for HTTPS rules.
func (r *Rule) TLSName() string { return r.tlsName }

// MaxSessions returns the current concurrent session cap for this rule.
func (r *Rule) MaxSessions() int {
	r.mgr.mu.Lock()
	defer r.mgr.mu.Unlock()
	return r.maxSessions
}

// IdleTimeout returns the relay idle timeout configured for this rule.
func (r *Rule) IdleTimeout() time.Duration { return r.idleTimeout }

// ACLAllows checks a real peer IPv4 address against the rule's allowedSources.
// Domain rules intentionally ignore source restrictions.
func (r *Rule) ACLAllows(ip netip.Addr) bool {
	if r.domain {
		return true
	}
	if !ip.Is4() || ip.Is4In6() {
		return false
	}
	for _, p := range r.allowed {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

type queueEntry struct {
	id         string
	conn       relay.Stream
	peerIP     netip.Addr
	peerPort   int
	acceptedAt time.Time
	deadline   time.Time
	expireAt   time.Time
	rule       *Rule
	timer      *time.Timer
	removed    bool
	waiter     *waitState
}

// waitState carries the domain business handler's wait for session READY or a
// terminal failure code.
type waitState struct {
	ch              chan string
	once            sync.Once
	mu              sync.Mutex
	cancel          func(code string)
	cancelRequested bool
}

func newWaitState() *waitState {
	return &waitState{ch: make(chan string, 1)}
}

func (w *waitState) finish(code string) {
	if w == nil {
		return
	}
	w.once.Do(func() {
		if code == "" {
			code = "IO_ERROR"
		}
		w.ch <- code
	})
}

func (w *waitState) setCancel(fn func(code string)) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.cancel = fn
	requested := w.cancelRequested
	w.mu.Unlock()
	if requested && fn != nil {
		go fn("CANCELED")
	}
}

func (w *waitState) requestCancel() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.cancelRequested = true
	fn := w.cancel
	w.mu.Unlock()
	if fn != nil {
		fn("CANCELED")
	}
}

// Session is one public connection / tunnel session.
type Session struct {
	id                string
	ticket            string
	rule              *Rule
	control           Control
	peerIP            netip.Addr
	peerPort          int
	public            relay.Stream
	data              *tls.Conn
	waiter            *waitState
	state             SessionState
	acceptedAt        time.Time
	bindAt            time.Time
	readyAt           time.Time
	deadline          time.Time
	bindReadyDeadline time.Time
	holdsPending      bool
	announced         bool
	closed            bool
	timer             *time.Timer
	ctx               context.Context
	cancel            context.CancelFunc
	bytesUp           atomic.Int64 // device -> client payload bytes
	bytesDown         atomic.Int64 // client -> device payload bytes
}

type finalizeAction struct {
	session    *Session
	code       string
	sendCancel bool
	durationMs int64
	pub        relay.Stream
	data       *tls.Conn
}

// Manager owns all sessions, per-rule queues and quota accounting.
type Manager struct {
	opts     managerOptions
	provider LimitsProvider
	log      *slog.Logger
	now      func() time.Time

	mu         sync.Mutex
	rules      map[*Rule]struct{}
	rr         []*Rule
	rrCursor   int
	nextRule   uint64
	sessions   map[string]*Session
	stats      map[string]*devStats
	buckets    map[string]*relay.Bucket
	stopped    bool
	historySeq uint64
	history    []HistoryEntry

	hookMu sync.RWMutex
	hook   AdmissionHook
}

// SetAdmissionHook installs the optional managed-policy admission hook.
func (m *Manager) SetAdmissionHook(h AdmissionHook) {
	m.hookMu.Lock()
	m.hook = h
	m.hookMu.Unlock()
}

func (m *Manager) allowConnection(rule *Rule, ip netip.Addr) (bool, string) {
	m.hookMu.RLock()
	h := m.hook
	m.hookMu.RUnlock()
	if h == nil || rule == nil {
		return true, ""
	}
	var allowed bool
	var code string
	if rule.domain {
		if dh, ok := h.(DomainAdmissionHook); ok {
			allowed, code = dh.AllowDomainConnection(rule.deviceID, rule.ruleID)
		} else {
			allowed = true
		}
	} else {
		allowed, code = h.AllowConnection(rule.deviceID, rule.ruleID, rule.remotePort, ip)
	}
	if allowed {
		return true, ""
	}
	if code == "" || !protocol.ValidCode(code) {
		code = "ADMISSION_DENIED"
	}
	return false, code
}

func (m *Manager) appendHistoryLocked(h HistoryEntry) {
	m.historySeq++
	m.history = append(m.history, h)
	if len(m.history) > maxHistoryEntries {
		cp := make([]HistoryEntry, maxHistoryEntries)
		copy(cp, m.history[len(m.history)-maxHistoryEntries:])
		m.history = cp
	}
}

// NewManager creates a session manager.
func NewManager(provider LimitsProvider, opts Options) *Manager {
	mo := managerOptions{
		PairTimeout:      opts.PairTimeout,
		BindReadyTimeout: opts.BindReadyTimeout,
		WriteTimeout:     opts.WriteTimeout,
		DrainTimeout:     opts.DrainTimeout,
		Now:              opts.Now,
		Logger:           opts.Logger,
	}
	if mo.PairTimeout <= 0 {
		mo.PairTimeout = DefaultPairTimeout
	}
	if mo.BindReadyTimeout <= 0 {
		mo.BindReadyTimeout = DefaultBindReadyTimeout
	}
	if mo.WriteTimeout <= 0 {
		mo.WriteTimeout = DefaultWriteTimeout
	}
	if mo.DrainTimeout <= 0 {
		mo.DrainTimeout = DefaultDrainTimeout
	}
	if mo.Now == nil {
		mo.Now = time.Now
	}
	if mo.Logger == nil {
		mo.Logger = slog.New(slog.DiscardHandler)
	}
	return &Manager{
		opts:     mo,
		provider: provider,
		log:      mo.Logger,
		now:      mo.Now,
		rules:    make(map[*Rule]struct{}),
		sessions: make(map[string]*Session),
		stats:    make(map[string]*devStats),
		buckets:  make(map[string]*relay.Bucket),
	}
}

// RegisterRule creates a live rule runtime. The caller must eventually call
// RemoveRule (or RemoveByControl) to revoke it.
func (m *Manager) RegisterRule(p RuleParams) *Rule {
	if p.IdleTimeoutSec <= 0 {
		p.IdleTimeoutSec = int(DefaultIdleTimeout / time.Second)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextRule++
	r := &Rule{
		mgr:         m,
		instance:    m.nextRule,
		control:     p.Control,
		deviceID:    p.DeviceID,
		ruleID:      p.RuleID,
		gen:         p.Gen,
		remotePort:  p.RemotePort,
		allowed:     append([]netip.Prefix(nil), p.AllowedSources...),
		maxSessions: p.MaxSessions,
		idleTimeout: time.Duration(p.IdleTimeoutSec) * time.Second,
		domain:      p.Domain,
		serviceType: p.ServiceType,
		label:       p.Label,
		fullHost:    p.FullHost,
		tlsName:     p.TLSName,
	}
	cid := p.Control.ControlID()
	if _, ok := m.buckets[cid]; !ok {
		m.buckets[cid] = relay.NewBucket(p.Control.Limits().BandwidthKbps, m.opts.Now)
	}
	r.deviceBucket = m.buckets[cid]
	r.ruleBucket = relay.NewAdjustable(p.BandwidthKbps, m.opts.Now)
	m.rules[r] = struct{}{}
	m.rr = append(m.rr, r)
	return r
}

func (m *Manager) statsLocked(controlID string) *devStats {
	ds := m.stats[controlID]
	if ds == nil {
		ds = &devStats{}
		m.stats[controlID] = ds
	}
	return ds
}

func (m *Manager) totalLocked() (pending, active, queued int) {
	for _, ds := range m.stats {
		pending += ds.pending
		active += ds.active
		queued += ds.queued
	}
	return
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// canReserveLocked checks whether a new session for rule fits all session and
// pending quotas at node, device and rule layers.
func (m *Manager) canReserveLocked(rule *Rule, now time.Time) bool {
	if rule == nil || rule.closed || rule.control == nil || !rule.control.AdmissionAllowed() {
		return false
	}
	nl := m.provider.NodeLimits()
	if nl.MaxSessions <= 0 || nl.MaxPending <= 0 {
		return false
	}
	lim := rule.control.Limits()
	cid := rule.control.ControlID()
	var devPending, devActive int
	if ds := m.stats[cid]; ds != nil {
		devPending, devActive = ds.pending, ds.active
	}
	totalPending, totalActive, _ := m.totalLocked()
	devMaxSessions := minInt(lim.MaxSessions, nl.MaxSessions)
	devMaxPending := minInt(lim.MaxPending, nl.MaxPending)
	if devPending+devActive >= devMaxSessions {
		return false
	}
	if devPending >= devMaxPending {
		return false
	}
	if totalPending+totalActive >= nl.MaxSessions {
		return false
	}
	if totalPending >= nl.MaxPending {
		return false
	}
	if rule.sessions >= rule.maxSessions {
		return false
	}
	return true
}

func randomHex16() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomTicket() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// reserveLocked atomically reserves session and pending quota and creates a
// pending session. Caller must have verified canReserveLocked.
func (m *Manager) reserveLocked(rule *Rule, peerIP netip.Addr, peerPort int, conn relay.Stream, acceptedAt, now time.Time, waiter *waitState) *Session {
	var id, ticket string
	for {
		var err error
		id, err = randomHex16()
		if err != nil {
			return nil
		}
		if _, exists := m.sessions[id]; !exists {
			break
		}
	}
	ticket, err := randomTicket()
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{
		id:           id,
		ticket:       ticket,
		rule:         rule,
		control:      rule.control,
		peerIP:       peerIP,
		peerPort:     peerPort,
		public:       conn,
		waiter:       waiter,
		state:        StatePending,
		acceptedAt:   acceptedAt,
		deadline:     acceptedAt.Add(m.opts.PairTimeout),
		holdsPending: true,
		ctx:          ctx,
		cancel:       cancel,
	}
	if waiter != nil {
		sess := s
		waiter.setCancel(func(code string) {
			m.finalizeSession(sess, code, true)
		})
	}
	m.sessions[id] = s
	ds := m.statsLocked(rule.control.ControlID())
	ds.pending++
	rule.sessions++
	wait := s.deadline.Sub(now)
	if wait <= 0 {
		wait = time.Millisecond
	}
	sid := id
	s.timer = time.AfterFunc(wait, func() { m.onPairDeadline(sid) })
	return s
}

// HandleAccept handles one accepted public TCP connection for rule. It either
// rejects the connection (ACL, quota, queue full), queues it, or reserves a
// pending session and sends OPEN. It never blocks on network I/O.
func (m *Manager) HandleAccept(rule *Rule, conn relay.Stream, remote netip.AddrPort, acceptedAt time.Time) {
	m.accept(rule, conn, remote, acceptedAt, nil)
}

// AcceptAndWait admits a domain business stream and waits until the session is
// READY or fails. On success the relay owns conn and runs until the session
// ends; the caller keeps the paired business endpoint.
func (m *Manager) AcceptAndWait(ctx context.Context, rule *Rule, conn relay.Stream, remote netip.AddrPort, acceptedAt time.Time) (string, bool) {
	waiter := newWaitState()
	m.accept(rule, conn, remote, acceptedAt, waiter)
	select {
	case code := <-waiter.ch:
		return code, code == "READY"
	case <-ctx.Done():
		waiter.requestCancel()
		select {
		case code := <-waiter.ch:
			return code, false
		case <-time.After(200 * time.Millisecond):
			return "CANCELED", false
		}
	}
}

func (m *Manager) accept(rule *Rule, conn relay.Stream, remote netip.AddrPort, acceptedAt time.Time, waiter *waitState) {
	if rule == nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		if waiter != nil {
			waiter.finish("INTERNAL_ERROR")
		}
		return
	}
	ip := remote.Addr().Unmap()
	port := int(remote.Port())
	if rule.domain {
		if !ip.Is4() || ip.Is4In6() {
			ip = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		if port < 1 || port > 65535 {
			port = 1
		}
	} else if !ip.Is4() || ip.Is4In6() || !rule.ACLAllows(ip) {
		m.mu.Lock()
		if rule.Alive() {
			ds := m.statsLocked(rule.control.ControlID())
			ds.aclDrops++
		}
		m.mu.Unlock()
		_ = conn.Close()
		if waiter != nil {
			waiter.finish("ACL_DENIED")
		}
		m.log.Info("rule_acl_deny",
			"event", "rule_acl_deny", "deviceId", rule.deviceID, "ruleId", rule.ruleID,
			"gen", rule.gen, "peerIp", ip.String(), "peerPort", port, "code", "ACL_DENIED")
		return
	}
	if allowed, code := m.allowConnection(rule, ip); !allowed {
		_ = conn.Close()
		if waiter != nil {
			waiter.finish(code)
		}
		m.log.Info("admission_rejected",
			"event", "admission_rejected", "deviceId", rule.deviceID, "ruleId", rule.ruleID,
			"gen", rule.gen, "peerIp", ip.String(), "peerPort", port, "code", code)
		return
	}
	now := m.now()
	if acceptedAt.IsZero() {
		acceptedAt = now
	}
	deadline := acceptedAt.Add(m.opts.PairTimeout)

	m.mu.Lock()
	if m.stopped || !rule.Alive() || !rule.control.AdmissionAllowed() || !now.Before(deadline) {
		m.mu.Unlock()
		_ = conn.Close()
		if waiter != nil {
			waiter.finish("DEVICE_UNAVAILABLE")
		}
		m.log.Info("admission_rejected",
			"event", "admission_rejected", "deviceId", rule.deviceID, "ruleId", rule.ruleID,
			"gen", rule.gen, "code", "DEVICE_UNAVAILABLE")
		return
	}
	// Flush any queued work first so a new arrival cannot jump the queue.
	m.drainLocked(now)
	if !rule.Alive() || !rule.control.AdmissionAllowed() || !now.Before(deadline) {
		m.mu.Unlock()
		_ = conn.Close()
		if waiter != nil {
			waiter.finish("DEVICE_UNAVAILABLE")
		}
		return
	}
	ds := m.statsLocked(rule.control.ControlID())
	if m.canReserveLocked(rule, now) {
		s := m.reserveLocked(rule, ip, port, conn, acceptedAt, now, waiter)
		if s == nil {
			ds.quotaDrops++
			m.mu.Unlock()
			_ = conn.Close()
			if waiter != nil {
				waiter.finish("QUOTA_EXCEEDED")
			}
			m.log.Error("session_reserve_failed", "event", "session_reserve_failed",
				"deviceId", rule.deviceID, "ruleId", rule.ruleID, "code", "INTERNAL_ERROR")
			return
		}
		open := &protocol.Open{
			ControlID: rule.control.ControlID(),
			RuleID:    rule.ruleID,
			Gen:       rule.gen,
			SessionID: s.id,
			Ticket:    s.ticket,
			PeerIP:    ip.String(),
			PeerPort:  port,
		}
		if rule.control.EnqueueOpen(open) {
			s.announced = true
			m.mu.Unlock()
			m.log.Info("session_open",
				"event", "session_open", "deviceId", rule.deviceID, "ruleId", rule.ruleID,
				"gen", rule.gen, "sessionId", s.id, "peerIp", ip.String(), "peerPort", port,
				"durationMs", now.Sub(acceptedAt).Milliseconds())
			return
		}
		// Control queue full: release the reservation and reject.
		ds.quotaDrops++
		act, ok := m.finalizeLocked(s, "OPEN_QUEUE_FULL", false, now)
		m.mu.Unlock()
		if ok {
			m.runActions([]finalizeAction{act})
		}
		m.drain()
		m.log.Warn("session_reject", "event", "session_reject", "deviceId", rule.deviceID,
			"ruleId", rule.ruleID, "gen", rule.gen, "code", "OPEN_QUEUE_FULL")
		return
	}

	// Capacity is full: try short queueing if enabled at node and device.
	nl := m.provider.NodeLimits()
	lim := rule.control.Limits()
	queueEnabled := nl.QueueTimeoutMs > 0 && nl.MaxQueued > 0 && lim.MaxQueued > 0
	if queueEnabled {
		deviceQueueCap := minInt(lim.MaxQueued, nl.MaxQueued)
		_, _, totalQueued := m.totalLocked()
		if ds.queued < deviceQueueCap && totalQueued < nl.MaxQueued {
			queueID, idErr := randomHex16()
			if idErr != nil {
				ds.quotaDrops++
				m.mu.Unlock()
				_ = conn.Close()
				if waiter != nil {
					waiter.finish("INTERNAL_ERROR")
				}
				return
			}
			timeout := time.Duration(nl.QueueTimeoutMs) * time.Millisecond
			expireAt := now.Add(timeout)
			if expireAt.After(deadline) {
				expireAt = deadline
			}
			e := &queueEntry{
				id:         queueID,
				conn:       conn,
				peerIP:     ip,
				peerPort:   port,
				acceptedAt: acceptedAt,
				deadline:   deadline,
				expireAt:   expireAt,
				rule:       rule,
				waiter:     waiter,
			}
			rule.queue = append(rule.queue, e)
			ds.queued++
			wait := expireAt.Sub(now)
			if wait <= 0 {
				wait = time.Millisecond
			}
			e.timer = time.AfterFunc(wait, func() { m.onQueueTimeout(e) })
			if waiter != nil {
				entry := e
				waiter.setCancel(func(code string) {
					go m.cancelQueueEntry(entry, code)
				})
			}
			position := len(rule.queue)
			m.mu.Unlock()
			m.log.Info("session_queued",
				"event", "session_queued", "deviceId", rule.deviceID, "ruleId", rule.ruleID,
				"gen", rule.gen, "peerIp", ip.String(), "peerPort", port,
				"queuePosition", position, "queueTimeoutMs", nl.QueueTimeoutMs)
			return
		}
	}
	ds.quotaDrops++
	code := "QUOTA_EXCEEDED"
	if queueEnabled {
		code = "QUEUE_FULL"
	}
	m.mu.Unlock()
	_ = conn.Close()
	if waiter != nil {
		waiter.finish(code)
	}
	m.log.Info("session_reject", "event", "session_reject", "deviceId", rule.deviceID,
		"ruleId", rule.ruleID, "gen", rule.gen, "code", code)
}

func (m *Manager) cancelQueueEntry(e *queueEntry, code string) {
	if e == nil {
		return
	}
	m.mu.Lock()
	if e.removed || e.rule == nil {
		m.mu.Unlock()
		return
	}
	r := e.rule
	idx := -1
	for i, q := range r.queue {
		if q == e {
			idx = i
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		return
	}
	e.removed = true
	r.queue = append(r.queue[:idx], r.queue[idx+1:]...)
	if e.timer != nil {
		e.timer.Stop()
	}
	now := m.now()
	if ds := m.stats[r.control.ControlID()]; ds != nil {
		ds.queued--
	}
	m.appendHistoryLocked(queueHistoryEntry(e, r, "queued", code, now))
	m.mu.Unlock()
	_ = e.conn.Close()
	if e.waiter != nil {
		e.waiter.finish(code)
	}
	m.log.Info("session_queue_canceled", "event", "session_queue_canceled",
		"deviceId", r.deviceID, "ruleId", r.ruleID, "gen", r.gen,
		"queueId", e.id, "code", code)
}

// finalizeLocked removes a session from the table, releases its quotas exactly
// once and computes the side effects to run outside the lock. Caller holds
// m.mu.
func (m *Manager) finalizeLocked(s *Session, code string, wantCancel bool, now time.Time) (finalizeAction, bool) {
	if s == nil || s.closed {
		return finalizeAction{}, false
	}
	prev := s.state
	if prev == StateClosed || prev == StateClosing {
		return finalizeAction{}, false
	}
	s.closed = true
	s.state = StateClosing
	if s.timer != nil {
		s.timer.Stop()
	}
	delete(m.sessions, s.id)
	// Record one bounded history entry per closed connection. Reading the
	// atomic byte counters here is safe and gives the final settled totals.
	hist := HistoryEntry{
		Ref: "s_" + s.id, ID: s.id,
		DeviceID: s.rule.deviceID, RuleID: s.rule.ruleID, ControlID: s.control.ControlID(),
		Gen: s.rule.gen, RemotePort: s.rule.remotePort,
		PeerIP: s.peerIP.String(), PeerPort: s.peerPort,
		AcceptedAt: s.acceptedAt, BindAt: s.bindAt, ReadyAt: s.readyAt,
		ClosedAt: now, StateAtClose: prev.String(), Code: code,
		BytesUp: s.bytesUp.Load(), BytesDown: s.bytesDown.Load(),
	}
	hist.DurationMs = now.Sub(s.acceptedAt).Milliseconds()
	if !s.readyAt.IsZero() {
		hist.PairMs = s.readyAt.Sub(s.acceptedAt).Milliseconds()
		hist.QueueMs = s.readyAt.Sub(s.acceptedAt).Milliseconds()
	} else {
		hist.PairMs = now.Sub(s.acceptedAt).Milliseconds()
	}
	m.appendHistoryLocked(hist)
	ds := m.stats[s.control.ControlID()]
	switch prev {
	case StatePending, StateBinding:
		if s.holdsPending {
			if ds != nil {
				ds.pending--
			}
			s.holdsPending = false
		}
		if s.rule != nil {
			s.rule.sessions--
		}
	case StateActive:
		if ds != nil {
			ds.active--
		}
		if s.rule != nil {
			s.rule.sessions--
		}
	}
	s.state = StateClosed
	if s.waiter != nil {
		s.waiter.finish(code)
	}
	act := finalizeAction{
		session:    s,
		code:       code,
		sendCancel: wantCancel && s.announced && s.control != nil && s.control.Active(),
		durationMs: now.Sub(s.acceptedAt).Milliseconds(),
		pub:        s.public,
		data:       s.data,
	}
	return act, true
}

func closeTLSConn(c *tls.Conn) {
	if c == nil {
		return
	}
	_ = c.SetDeadline(time.Now())
	_ = c.Close()
}

// runActions closes sockets and sends CANCEL frames for finalised sessions. It
// must be called without holding m.mu (except from drainLocked where no manager
// re-entry occurs).
func (m *Manager) runActions(actions []finalizeAction) {
	for _, a := range actions {
		s := a.session
		if s.cancel != nil {
			s.cancel()
		}
		if a.pub != nil {
			if a.code == "OK" {
				if gc, ok := a.pub.(interface{ CloseGraceful() error }); ok {
					_ = gc.CloseGraceful()
				} else {
					_ = a.pub.Close()
				}
			} else {
				_ = a.pub.Close()
			}
		}
		closeTLSConn(a.data)
		if a.sendCancel {
			s.control.EnqueueCancel(s.id, a.code)
		}
		m.log.Info("session_closed",
			"event", "session_closed",
			"deviceId", s.rule.deviceID, "controlId", s.control.ControlID(),
			"ruleId", s.rule.ruleID, "gen", s.rule.gen, "sessionId", s.id,
			"code", a.code, "durationMs", a.durationMs,
			"bytesUp", s.bytesUp.Load(), "bytesDown", s.bytesDown.Load())
	}
}

func (m *Manager) finalizeSession(s *Session, code string, wantCancel bool) {
	m.mu.Lock()
	act, ok := m.finalizeLocked(s, code, wantCancel, m.now())
	m.mu.Unlock()
	if ok {
		m.runActions([]finalizeAction{act})
	}
	m.drain()
}

func (m *Manager) onPairDeadline(sessionID string) {
	m.mu.Lock()
	s := m.sessions[sessionID]
	if s == nil || (s.state != StatePending && s.state != StateBinding) {
		m.mu.Unlock()
		return
	}
	now := m.now()
	if now.Before(s.deadline) {
		if s.timer != nil {
			s.timer.Stop()
		}
		s.timer = time.AfterFunc(s.deadline.Sub(now), func() { m.onPairDeadline(sessionID) })
		m.mu.Unlock()
		return
	}
	if ds := m.stats[s.control.ControlID()]; ds != nil {
		ds.pairTimeouts++
	}
	act, ok := m.finalizeLocked(s, "PAIR_TIMEOUT", true, now)
	m.mu.Unlock()
	if ok {
		m.runActions([]finalizeAction{act})
	}
	m.drain()
}

func (m *Manager) onQueueTimeout(e *queueEntry) {
	if e == nil {
		return
	}
	m.mu.Lock()
	if e.removed || e.rule == nil || e.rule.closed {
		e.removed = true
		m.mu.Unlock()
		return
	}
	r := e.rule
	idx := -1
	for i, q := range r.queue {
		if q == e {
			idx = i
			break
		}
	}
	if idx < 0 {
		e.removed = true
		m.mu.Unlock()
		return
	}
	e.removed = true
	r.queue = append(r.queue[:idx], r.queue[idx+1:]...)
	if e.timer != nil {
		e.timer.Stop()
	}
	now := m.now()
	queuedMs := now.Sub(e.acceptedAt).Milliseconds()
	if ds := m.stats[r.control.ControlID()]; ds != nil {
		ds.queued--
		ds.queueTimeouts++
	}
	m.appendHistoryLocked(queueHistoryEntry(e, r, "queued", "QUEUE_TIMEOUT", now))
	m.mu.Unlock()
	_ = e.conn.Close()
	if e.waiter != nil {
		e.waiter.finish("QUEUE_TIMEOUT")
	}
	m.log.Info("session_queue_timeout",
		"event", "session_queue_timeout", "deviceId", r.deviceID, "ruleId", r.ruleID,
		"gen", r.gen, "peerIp", e.peerIP.String(), "peerPort", e.peerPort,
		"code", "QUEUE_TIMEOUT", "durationMs", queuedMs)
}

// drainLocked dispatches queued connections in per-rule FIFO order,
// round-robin across rules, whenever capacity is available. Caller holds m.mu.
func (m *Manager) drainLocked(now time.Time) {
	for {
		if m.stopped || len(m.rr) == 0 {
			return
		}
		progressed := false
		n := len(m.rr)
		for i := 0; i < n; i++ {
			idx := (m.rrCursor + i) % n
			r := m.rr[idx]
			if r == nil || len(r.queue) == 0 || r.closed {
				continue
			}
			if !r.control.AdmissionAllowed() {
				continue
			}
			head := r.queue[0]
			if head.removed {
				r.queue = r.queue[1:]
				progressed = true
				break
			}
			if !now.Before(head.expireAt) {
				// The timer has not fired yet (or lost the race); count it as a
				// queue timeout now.
				r.queue = r.queue[1:]
				head.removed = true
				if head.timer != nil {
					head.timer.Stop()
				}
				if ds := m.stats[r.control.ControlID()]; ds != nil {
					ds.queued--
					ds.queueTimeouts++
				}
				m.appendHistoryLocked(queueHistoryEntry(head, r, "queued", "QUEUE_TIMEOUT", now))
				_ = head.conn.Close()
				if head.waiter != nil {
					head.waiter.finish("QUEUE_TIMEOUT")
				}
				m.log.Info("session_queue_timeout",
					"event", "session_queue_timeout", "deviceId", r.deviceID, "ruleId", r.ruleID,
					"gen", r.gen, "peerIp", head.peerIP.String(), "peerPort", head.peerPort,
					"code", "QUEUE_TIMEOUT", "durationMs", now.Sub(head.acceptedAt).Milliseconds())
				progressed = true
				break
			}
			if allowed, code := m.allowConnection(r, head.peerIP); !allowed {
				r.queue = r.queue[1:]
				head.removed = true
				if head.timer != nil {
					head.timer.Stop()
				}
				if ds := m.stats[r.control.ControlID()]; ds != nil {
					ds.queued--
				}
				m.appendHistoryLocked(queueHistoryEntry(head, r, "queued", code, now))
				_ = head.conn.Close()
				if head.waiter != nil {
					head.waiter.finish(code)
				}
				m.log.Info("session_reject",
					"event", "session_reject", "deviceId", r.deviceID, "ruleId", r.ruleID,
					"gen", r.gen, "peerIp", head.peerIP.String(), "code", code, "queued", true)
				progressed = true
				break
			}
			if !m.canReserveLocked(r, now) {
				continue
			}
			// Remove head and reserve atomically.
			r.queue = r.queue[1:]
			head.removed = true
			if head.timer != nil {
				head.timer.Stop()
			}
			ds := m.statsLocked(r.control.ControlID())
			ds.queued--
			s := m.reserveLocked(r, head.peerIP, head.peerPort, head.conn, head.acceptedAt, now, head.waiter)
			if s == nil {
				ds.quotaDrops++
				_ = head.conn.Close()
				if head.waiter != nil {
					head.waiter.finish("QUOTA_EXCEEDED")
				}
				progressed = true
				break
			}
			open := &protocol.Open{
				ControlID: r.control.ControlID(),
				RuleID:    r.ruleID,
				Gen:       r.gen,
				SessionID: s.id,
				Ticket:    s.ticket,
				PeerIP:    head.peerIP.String(),
				PeerPort:  head.peerPort,
			}
			if r.control.EnqueueOpen(open) {
				s.announced = true
				m.rrCursor = (idx + 1) % len(m.rr)
				m.log.Info("session_open",
					"event", "session_open", "deviceId", r.deviceID, "ruleId", r.ruleID,
					"gen", r.gen, "sessionId", s.id, "peerIp", head.peerIP.String(),
					"peerPort", head.peerPort, "durationMs", now.Sub(head.acceptedAt).Milliseconds(),
					"queued", true)
				progressed = true
				break
			}
			ds.quotaDrops++
			act, ok := m.finalizeLocked(s, "OPEN_QUEUE_FULL", false, now)
			if ok {
				m.runActions([]finalizeAction{act})
			}
			progressed = true
			break
		}
		if !progressed {
			return
		}
	}
}

// drain runs queue dispatch outside any caller lock.
func (m *Manager) drain() {
	m.mu.Lock()
	m.drainLocked(m.now())
	m.mu.Unlock()
}

func queueHistoryEntry(e *queueEntry, r *Rule, state, code string, now time.Time) HistoryEntry {
	h := HistoryEntry{
		Ref: "q_" + e.id, ID: e.id, DeviceID: r.deviceID, RuleID: r.ruleID,
		ControlID: r.control.ControlID(), Gen: r.gen, RemotePort: r.remotePort,
		PeerIP: e.peerIP.String(), PeerPort: e.peerPort, AcceptedAt: e.acceptedAt,
		ClosedAt: now, StateAtClose: state, Code: code,
	}
	h.DurationMs = now.Sub(e.acceptedAt).Milliseconds()
	h.QueueMs = h.DurationMs
	return h
}

// HandleOpenError fails a pending session when the device reports OPEN_ERROR.
// Unknown or duplicate reports are ignored.
func (m *Manager) HandleOpenError(controlID, sessionID, code string) {
	m.mu.Lock()
	s := m.sessions[sessionID]
	if s == nil || s.control.ControlID() != controlID || s.state != StatePending {
		m.mu.Unlock()
		return
	}
	act, ok := m.finalizeLocked(s, code, false, m.now())
	m.mu.Unlock()
	if ok {
		m.runActions([]finalizeAction{act})
	}
	m.drain()
}

// HandleCancelFromDevice terminates a pending, binding or active session upon
// device CANCEL. Duplicate or unknown cancels are ignored.
func (m *Manager) HandleCancelFromDevice(controlID, sessionID, code string) {
	m.mu.Lock()
	s := m.sessions[sessionID]
	if s == nil || s.control.ControlID() != controlID {
		m.mu.Unlock()
		return
	}
	act, ok := m.finalizeLocked(s, code, false, m.now())
	m.mu.Unlock()
	if ok {
		m.runActions([]finalizeAction{act})
	}
	m.drain()
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// HandleBind validates BIND on a freshly accepted data TLS connection, writes
// READY and then runs the relay until the session ends. It takes ownership of
// conn and always closes it before returning.
func (m *Manager) HandleBind(b *protocol.Bind, conn *tls.Conn) {
	if b == nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	now := m.now()
	var s *Session
	var expiredAction *finalizeAction
	deniedReason := ""
	m.mu.Lock()
	sess := m.sessions[b.SessionID]
	if sess != nil && sess.state == StatePending {
		ruleOK := sess.rule != nil && sess.rule.Alive() &&
			sess.rule.control.ControlID() == b.ControlID &&
			sess.rule.ruleID == b.RuleID && sess.rule.gen == b.Gen
		switch {
		case sess.control.ControlID() != b.ControlID || !sess.control.Active() || !ruleOK:
			// Wrong generation/rule or revoked control: never consume.
		case subtle.ConstantTimeCompare([]byte(sess.ticket), []byte(b.Ticket)) != 1:
			// Wrong ticket does not consume the legitimate session.
		case !now.Before(sess.deadline):
			// Expired ticket: fail the session by timeout, do not revive.
			if ds := m.stats[sess.control.ControlID()]; ds != nil {
				ds.pairTimeouts++
			}
			if act, ok := m.finalizeLocked(sess, "PAIR_TIMEOUT", true, now); ok {
				expiredAction = &act
			}
		default:
			sess.state = StateBinding
			sess.data = conn
			sess.bindAt = now
			sess.bindReadyDeadline = now.Add(m.opts.BindReadyTimeout)
			if sess.deadline.Before(sess.bindReadyDeadline) {
				sess.bindReadyDeadline = sess.deadline
			}
			s = sess
		}
	}
	var deniedAction *finalizeAction
	if s != nil {
		if allowed, code := m.allowConnection(s.rule, s.peerIP); !allowed {
			if act, ok := m.finalizeLocked(s, code, true, now); ok {
				deniedAction = &act
			}
			s = nil
			deniedReason = code
		}
	}
	m.mu.Unlock()

	if s == nil {
		if expiredAction != nil {
			m.runActions([]finalizeAction{*expiredAction})
			m.drain()
		}
		if deniedAction != nil {
			m.runActions([]finalizeAction{*deniedAction})
			m.drain()
		}
		_ = conn.SetWriteDeadline(now.Add(m.opts.BindReadyTimeout))
		errCode := "TICKET_INVALID"
		if deniedReason != "" {
			errCode = "ADMISSION_DENIED"
		}
		_ = protocol.WriteFrame(conn, &protocol.ErrorMsg{ReqID: b.ReqID, Code: errCode, Retryable: false})
		_ = conn.Close()
		m.log.Info("data_bind_rejected",
			"event", "data_bind_rejected", "sessionId", b.SessionID, "controlId", b.ControlID,
			"ruleId", b.RuleID, "code", errCode, "reason", deniedReason)
		return
	}

	// Pending -> binding. Write READY under min(BIND budget, hard deadline).
	_ = conn.SetWriteDeadline(s.bindReadyDeadline)
	err := protocol.WriteFrame(conn, &protocol.Ready{ReqID: b.ReqID, SessionID: s.id})
	if err != nil {
		timedOut := isTimeoutErr(err) || !m.now().Before(s.bindReadyDeadline)
		code := "IO_ERROR"
		if timedOut {
			code = "PAIR_TIMEOUT"
		}
		m.mu.Lock()
		var act finalizeAction
		ok := false
		if !s.closed && s.state == StateBinding && s.data == conn {
			if timedOut {
				if ds := m.stats[s.control.ControlID()]; ds != nil {
					ds.pairTimeouts++
				}
			}
			act, ok = m.finalizeLocked(s, code, true, m.now())
		}
		m.mu.Unlock()
		_ = conn.Close()
		if ok {
			m.runActions([]finalizeAction{act})
			m.drain()
		}
		return
	}

	// READY fully written: activate if the session was not cancelled meanwhile.
	now = m.now()
	m.mu.Lock()
	policyDeny := ""
	if !s.closed && s.rule != nil && s.rule.Alive() {
		if allowed, code := m.allowConnection(s.rule, s.peerIP); !allowed {
			policyDeny = code
		}
	}
	if s.closed || s.state != StateBinding || s.data != conn || !s.control.Active() ||
		s.rule == nil || !s.rule.Alive() || policyDeny != "" {
		var act finalizeAction
		ok := false
		if !s.closed {
			code := "CANCELED"
			if policyDeny != "" {
				code = policyDeny
			}
			act, ok = m.finalizeLocked(s, code, policyDeny != "", now)
		}
		m.mu.Unlock()
		_ = conn.Close()
		if ok {
			m.runActions([]finalizeAction{act})
			m.drain()
		}
		return
	}
	s.state = StateActive
	s.readyAt = now
	if s.timer != nil {
		s.timer.Stop()
	}
	ds := m.statsLocked(s.control.ControlID())
	if s.holdsPending {
		ds.pending--
		s.holdsPending = false
	}
	ds.active++
	rule := s.rule
	durationMs := now.Sub(s.acceptedAt).Milliseconds()
	acceptedAt := s.acceptedAt
	if s.waiter != nil {
		s.waiter.finish("READY")
	}
	m.mu.Unlock()

	// Clear handshake deadlines before relaying.
	_ = conn.SetDeadline(time.Time{})
	_ = s.public.SetDeadline(time.Time{})
	m.log.Info("session_ready",
		"event", "session_ready", "deviceId", rule.deviceID, "controlId", s.control.ControlID(),
		"ruleId", rule.ruleID, "gen", rule.gen, "sessionId", s.id,
		"peerIp", s.peerIP.String(), "peerPort", s.peerPort,
		"durationMs", durationMs, "acceptToReadyMs", now.Sub(acceptedAt).Milliseconds())

	cfg := relay.Config{
		IdleTimeout:  rule.idleTimeout,
		WriteTimeout: m.opts.WriteTimeout,
		DrainTimeout: m.opts.DrainTimeout,
		DeviceBucket: rule.deviceBucket,
		RuleBucket:   rule.ruleBucket,
		BytesUp:      &s.bytesUp,
		BytesDown:    &s.bytesDown,
		Now:          m.opts.Now,
	}
	res := relay.Run(s.ctx, s.public, conn, cfg)
	m.onRelayResult(s, res)
}

func (m *Manager) onRelayResult(s *Session, res relay.Result) {
	m.mu.Lock()
	if s.closed {
		m.mu.Unlock()
		return
	}
	code := res.Code
	sendCancel := false
	switch {
	case res.Normal:
		code = "OK"
	case res.Canceled:
		if code == "" || code == relay.CodeCanceled {
			code = "CANCELED"
		}
	case res.Remote:
		if code == "" {
			code = "IO_ERROR"
		}
	default:
		if code == "" {
			code = "IO_ERROR"
		}
		sendCancel = true
	}
	act, ok := m.finalizeLocked(s, code, sendCancel, m.now())
	m.mu.Unlock()
	if ok {
		m.runActions([]finalizeAction{act})
	}
	m.drain()
}

// RemoveRule revokes a rule instance: closes its listener queue and cancels
// pending/binding/active sessions with CANCEL (when the control is active).
// Idempotent.
func (m *Manager) RemoveRule(rule *Rule, code string) {
	if rule == nil {
		return
	}
	m.mu.Lock()
	actions, conns := m.removeRuleLocked(rule, code, m.now())
	m.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	m.runActions(actions)
	m.drain()
}

func (m *Manager) removeRuleLocked(rule *Rule, code string, now time.Time) ([]finalizeAction, []relay.Stream) {
	if rule.closed {
		return nil, nil
	}
	rule.closed = true
	rule.closedAtomic.Store(true)
	delete(m.rules, rule)
	m.removeFromRRLocked(rule)
	var conns []relay.Stream
	ds := m.stats[rule.control.ControlID()]
	for _, e := range rule.queue {
		if e.removed {
			continue
		}
		e.removed = true
		if e.timer != nil {
			e.timer.Stop()
		}
		if ds != nil {
			ds.queued--
		}
		if e.waiter != nil {
			e.waiter.finish(code)
		}
		conns = append(conns, e.conn)
	}
	rule.queue = nil
	var actions []finalizeAction
	for _, s := range m.sessions {
		if s.rule == rule {
			if act, ok := m.finalizeLocked(s, code, true, now); ok {
				actions = append(actions, act)
			}
		}
	}
	return actions, conns
}

func (m *Manager) removeFromRRLocked(rule *Rule) {
	for i, r := range m.rr {
		if r == rule {
			m.rr = append(m.rr[:i], m.rr[i+1:]...)
			if len(m.rr) == 0 {
				m.rrCursor = 0
			} else if m.rrCursor > i {
				m.rrCursor--
				if m.rrCursor >= len(m.rr) {
					m.rrCursor = 0
				}
			} else if m.rrCursor >= len(m.rr) {
				m.rrCursor = 0
			}
			return
		}
	}
}

// RemoveByControl revokes every rule and session belonging to a control
// generation and clears its counters/buckets. Used when a control closes,
// is revoked, or the device is removed/disabled.
func (m *Manager) RemoveByControl(controlID, code string) {
	now := m.now()
	m.mu.Lock()
	var actions []finalizeAction
	var conns []relay.Stream
	var rules []*Rule
	for r := range m.rules {
		if r.control.ControlID() == controlID {
			rules = append(rules, r)
		}
	}
	for _, r := range rules {
		acts, cs := m.removeRuleLocked(r, code, now)
		actions = append(actions, acts...)
		conns = append(conns, cs...)
	}
	// Safety net: any session still associated with the control generation.
	for _, s := range m.sessions {
		if s.control.ControlID() == controlID {
			if act, ok := m.finalizeLocked(s, code, true, now); ok {
				actions = append(actions, act)
			}
		}
	}
	delete(m.stats, controlID)
	delete(m.buckets, controlID)
	m.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	m.runActions(actions)
	m.drain()
}

// DropQueuesByControl closes all queued (not yet announced) public connections
// for a control generation, e.g. when heartbeats pause dispatch.
func (m *Manager) DropQueuesByControl(controlID, code string) {
	m.mu.Lock()
	var conns []relay.Stream
	dropped := 0
	ds := m.stats[controlID]
	for r := range m.rules {
		if r.control.ControlID() != controlID {
			continue
		}
		for _, e := range r.queue {
			if e.removed {
				continue
			}
			e.removed = true
			if e.timer != nil {
				e.timer.Stop()
			}
			if ds != nil {
				ds.queued--
			}
			if e.waiter != nil {
				e.waiter.finish(code)
			}
			conns = append(conns, e.conn)
			dropped++
		}
		r.queue = nil
	}
	m.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	if dropped > 0 {
		m.log.Info("queues_dropped", "event", "queues_dropped", "controlId", controlID,
			"queued", dropped, "code", code)
	}
}

// StatsFor returns gauges and cumulative counters for a control generation.
func (m *Manager) StatsFor(controlID string) StatsSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	ds := m.stats[controlID]
	if ds == nil {
		return StatsSnapshot{}
	}
	return StatsSnapshot{
		Queued:  ds.queued,
		Pending: ds.pending,
		Active:  ds.active,
		Counters: Counters{
			QueueTimeouts: ds.queueTimeouts,
			QuotaDrops:    ds.quotaDrops,
			ACLDrops:      ds.aclDrops,
			PairTimeouts:  ds.pairTimeouts,
		},
	}
}

// ActiveCount returns the number of active (paired and relaying) sessions.
func (m *Manager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, active, _ := m.totalLocked()
	return active
}

// CancelQueuedAndPending closes all queued connections and cancels all
// pending/binding sessions (used on graceful shutdown), leaving active
// sessions to drain.
func (m *Manager) CancelQueuedAndPending(code string) {
	now := m.now()
	m.mu.Lock()
	var actions []finalizeAction
	var conns []relay.Stream
	dsByControl := m.stats
	for r := range m.rules {
		for _, e := range r.queue {
			if e.removed {
				continue
			}
			e.removed = true
			if e.timer != nil {
				e.timer.Stop()
			}
			if ds := dsByControl[r.control.ControlID()]; ds != nil {
				ds.queued--
			}
			if e.waiter != nil {
				e.waiter.finish(code)
			}
			conns = append(conns, e.conn)
		}
		r.queue = nil
	}
	for _, s := range m.sessions {
		if s.state == StatePending || s.state == StateBinding {
			if act, ok := m.finalizeLocked(s, code, true, now); ok {
				actions = append(actions, act)
			}
		}
	}
	m.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	m.runActions(actions)
}

// CancelAll cancels every remaining session (including active ones). Used to
// force shutdown after the drain deadline.
func (m *Manager) CancelAll(code string) {
	now := m.now()
	m.mu.Lock()
	var actions []finalizeAction
	for _, s := range m.sessions {
		if act, ok := m.finalizeLocked(s, code, false, now); ok {
			actions = append(actions, act)
		}
	}
	for r := range m.rules {
		for _, e := range r.queue {
			if !e.removed {
				e.removed = true
				if e.timer != nil {
					e.timer.Stop()
				}
				if ds := m.stats[r.control.ControlID()]; ds != nil {
					ds.queued--
				}
				if e.waiter != nil {
					e.waiter.finish(code)
				}
			}
		}
		r.queue = nil
	}
	m.mu.Unlock()
	m.runActions(actions)
}

// Stop prevents further queue dispatch; call after all sessions are closed.
func (m *Manager) Stop() {
	m.mu.Lock()
	m.stopped = true
	m.mu.Unlock()
}

// SessionStateForTest returns the state of a session by id, or StateClosed if
// unknown. Intended for tests.
func (m *Manager) SessionStateForTest(id string) SessionState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.sessions[id]; s != nil {
		return s.state
	}
	return StateClosed
}

// RuleCount returns the number of live rule runtimes.
func (m *Manager) RuleCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.rules)
}

// LiveSessions returns a point-in-time snapshot of queued connections and
// live sessions ordered by acceptance time.
func (m *Manager) LiveSessions() []SessionInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.liveLocked()
}

// AccountingSnapshot captures live and newly closed sessions under one lock.
// A missing span is reported if the bounded history wrapped since the last tick.
func (m *Manager) AccountingSnapshot(after uint64) ([]SessionInfo, []HistoryEntry, uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	first := m.historySeq - uint64(len(m.history))
	gap := after < first || after > m.historySeq
	if gap {
		after = first
	}
	return m.liveLocked(), append([]HistoryEntry(nil), m.history[after-first:]...), m.historySeq, gap
}
func (m *Manager) liveLocked() []SessionInfo {
	out := make([]SessionInfo, 0, len(m.sessions))
	for _, s := range m.sessions {
		if s.closed {
			continue
		}
		st := s.state.String()
		info := SessionInfo{
			Ref: "s_" + s.id, ID: s.id, Kind: "session", State: st,
			DeviceID: s.rule.deviceID, RuleID: s.rule.ruleID,
			ControlID: s.control.ControlID(), Gen: s.rule.gen, RemotePort: s.rule.remotePort,
			PeerIP: s.peerIP.String(), PeerPort: s.peerPort,
			AcceptedAt: s.acceptedAt, BindAt: s.bindAt, ReadyAt: s.readyAt,
			BindDeadline: s.bindReadyDeadline,
			BytesUp:      s.bytesUp.Load(), BytesDown: s.bytesDown.Load(),
			Announced: s.announced,
		}
		out = append(out, info)
	}
	for r := range m.rules {
		if r.closed {
			continue
		}
		for i, e := range r.queue {
			if e.removed {
				continue
			}
			out = append(out, SessionInfo{
				Ref: "q_" + e.id, ID: e.id, Kind: "queued", State: "queued",
				DeviceID: r.deviceID, RuleID: r.ruleID, ControlID: r.control.ControlID(),
				Gen: r.gen, RemotePort: r.remotePort,
				PeerIP: e.peerIP.String(), PeerPort: e.peerPort,
				AcceptedAt: e.acceptedAt, QueueDeadline: e.expireAt,
				Announced: false, QueuePosition: i + 1,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AcceptedAt.Equal(out[j].AcceptedAt) {
			return out[i].Ref < out[j].Ref
		}
		return out[i].AcceptedAt.Before(out[j].AcceptedAt)
	})
	return out
}

// LiveSession returns one live queued/session entry by reference.
func (m *Manager) LiveSession(ref string) (SessionInfo, bool) {
	for _, s := range m.LiveSessions() {
		if s.Ref == ref || s.ID == ref {
			return s, true
		}
	}
	return SessionInfo{}, false
}

// ConnectionHistory returns recently closed connections, newest first.
func (m *Manager) ConnectionHistory(limit int) []HistoryEntry {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.history)
	if n == 0 {
		return []HistoryEntry{}
	}
	start := n - limit
	if start < 0 {
		start = 0
	}
	out := make([]HistoryEntry, 0, n-start)
	for i := n - 1; i >= start; i-- {
		out = append(out, m.history[i])
	}
	return out
}

// Totals returns the current node-wide queued/pending/active counts.
func (m *Manager) Totals() (queued, pending, active int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pending, active, queued = m.totalLocked()
	return queued, pending, active
}

// TrafficTotals returns the sum of byte counters of live sessions.
func (m *Manager) TrafficTotals() (bytesUp, bytesDown int64, active int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if s.closed {
			continue
		}
		bytesUp += s.bytesUp.Load()
		bytesDown += s.bytesDown.Load()
		if s.state == StateActive {
			active++
		}
	}
	return
}

func (m *Manager) removeQueueEntryLocked(r *Rule, idx int, code string, now time.Time) *queueEntry {
	e := r.queue[idx]
	e.removed = true
	if e.timer != nil {
		e.timer.Stop()
	}
	r.queue = append(r.queue[:idx], r.queue[idx+1:]...)
	if ds := m.stats[r.control.ControlID()]; ds != nil {
		ds.queued--
	}
	m.appendHistoryLocked(queueHistoryEntry(e, r, "queued", code, now))
	if e.waiter != nil {
		e.waiter.finish(code)
	}
	return e
}

// DisconnectConnection cancels a queued connection or closes a live session
// by management reference. It returns "closed", "already_closed" or
// "not_found"; quota and sockets are released exactly once through the same
// finalisation path as protocol events.
func (m *Manager) DisconnectConnection(ref, code string) (string, error) {
	if !protocol.ValidCode(code) {
		code = "ADMIN_DISCONNECT"
	}
	now := m.now()
	m.mu.Lock()
	// Queued connection?
	for r := range m.rules {
		for i, e := range r.queue {
			if e.removed {
				continue
			}
			if e.id == ref || "q_"+e.id == ref {
				if r.closed {
					m.mu.Unlock()
					return "not_found", nil
				}
				removed := m.removeQueueEntryLocked(r, i, code, now)
				m.mu.Unlock()
				_ = removed.conn.Close()
				m.log.Info("session_queue_canceled", "event", "session_queue_canceled",
					"deviceId", r.deviceID, "ruleId", r.ruleID, "gen", r.gen,
					"queueId", removed.id, "code", code)
				return "closed", nil
			}
		}
	}
	sid := strings.TrimPrefix(ref, "s_")
	s := m.sessions[sid]
	if s == nil {
		m.mu.Unlock()
		return "not_found", nil
	}
	if s.closed {
		m.mu.Unlock()
		return "already_closed", nil
	}
	act, ok := m.finalizeLocked(s, code, true, now)
	m.mu.Unlock()
	if !ok {
		return "already_closed", nil
	}
	m.runActions([]finalizeAction{act})
	m.drain()
	return "closed", nil
}

// DisconnectDevice closes all queued and live connections belonging to a
// device without revoking its rules or listeners. It returns the references
// that were closed.
func (m *Manager) DisconnectDevice(deviceID, code string) []string {
	if !protocol.ValidCode(code) {
		code = "ADMIN_DISCONNECT"
	}
	now := m.now()
	m.mu.Lock()
	var actions []finalizeAction
	var conns []relay.Stream
	var closed []string
	for r := range m.rules {
		if r.deviceID != deviceID {
			continue
		}
		for len(r.queue) > 0 {
			idx := 0
			for idx < len(r.queue) && r.queue[idx].removed {
				idx++
			}
			if idx >= len(r.queue) {
				break
			}
			removed := m.removeQueueEntryLocked(r, idx, code, now)
			conns = append(conns, removed.conn)
			closed = append(closed, "q_"+removed.id)
		}
	}
	for _, s := range m.sessions {
		if s.closed || s.rule == nil || s.rule.deviceID != deviceID {
			continue
		}
		if act, ok := m.finalizeLocked(s, code, true, now); ok {
			actions = append(actions, act)
			closed = append(closed, "s_"+s.id)
		}
	}
	m.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	m.runActions(actions)
	m.drain()
	return closed
}

// CodeUpper normalises a device-provided code to a valid upper-case token,
// falling back to fallback when invalid. Protocol validation normally
// guarantees this already.
func CodeUpper(code, fallback string) string {
	if protocol.ValidCode(code) {
		return code
	}
	up := strings.ToUpper(code)
	if protocol.ValidCode(up) {
		return up
	}
	return fallback
}
