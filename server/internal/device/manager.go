package device

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"yeebox/server/internal/auth"
	"yeebox/server/internal/config"
	"yeebox/server/internal/protocol"
)

const (
	DefaultHandshakeTimeout  = 5 * time.Second
	DefaultFirstFrameTimeout = 3 * time.Second
	DefaultAuthErrorTimeout  = 3 * time.Second
	DefaultWriteTimeout      = 5 * time.Second
	DefaultPauseAfter        = 30 * time.Second
	DefaultDeadAfter         = 45 * time.Second
	DefaultStatsInterval     = 10 * time.Second
	DefaultWatchdogInterval  = 200 * time.Millisecond
	DefaultHandshakeSlots    = 16
	DefaultPerIPHandshake    = 4
)

// HistoryEvent is one bounded connection/auth lifecycle record per device.
// It never contains tokens, ticket values or payload bytes.
type HistoryEvent struct {
	At        time.Time `json:"at"`
	DeviceID  string    `json:"deviceId"`
	Kind      string    `json:"kind"`
	ControlID string    `json:"controlId,omitempty"`
	Code      string    `json:"code,omitempty"`
	Firmware  string    `json:"firmware,omitempty"`
	PeerIP    string    `json:"peerIp,omitempty"`
}

const maxDeviceHistory = 200

func (m *Manager) noteHistory(ev HistoryEvent) {
	if ev.DeviceID == "" {
		return
	}
	m.histMu.Lock()
	defer m.histMu.Unlock()
	h := append(m.history[ev.DeviceID], ev)
	if len(h) > maxDeviceHistory {
		h = append([]HistoryEvent(nil), h[len(h)-maxDeviceHistory:]...)
	}
	m.history[ev.DeviceID] = h
}

// DeviceHistory returns a copy of the bounded lifecycle history for a device,
// oldest first.
func (m *Manager) DeviceHistory(deviceID string) []HistoryEvent {
	m.histMu.Lock()
	defer m.histMu.Unlock()
	src := m.history[deviceID]
	out := make([]HistoryEvent, len(src))
	copy(out, src)
	return out
}

// Manager owns the TLS access listener, the handshake budget, the auth failure
// limiter and the per-device control registry.
type Manager struct {
	cfgProvider ConfigProvider
	hooks       Hooks
	log         *slog.Logger
	opts        Options
	now         func() time.Time
	limiter     *auth.Limiter
	tlsConfig   *tls.Config

	startOnce      sync.Once
	startErr       error
	started        atomic.Bool
	closing        atomic.Bool
	acceptStopCh   chan struct{}
	acceptDone     chan struct{}
	stopAcceptOnce sync.Once
	lnMu           sync.Mutex
	ln             *net.TCPListener

	registryMu sync.Mutex
	controls   map[string]*Control

	histMu  sync.Mutex
	history map[string][]HistoryEvent

	hsMu    sync.Mutex
	hsTotal int
	hsPerIP map[netip.Addr]int

	wg        sync.WaitGroup // connection handler goroutines
	controlWG sync.WaitGroup // control writer/watchdog/stats goroutines
	closeOnce sync.Once
}

// NewManager creates a device manager. Start must be called to open the
// listener.
func NewManager(cfgProvider ConfigProvider, hooks Hooks, opts Options) *Manager {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if opts.FirstFrameTimeout <= 0 {
		opts.FirstFrameTimeout = DefaultFirstFrameTimeout
	}
	if opts.AuthErrorTimeout <= 0 {
		opts.AuthErrorTimeout = DefaultAuthErrorTimeout
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = DefaultWriteTimeout
	}
	if opts.PauseAfter <= 0 {
		opts.PauseAfter = DefaultPauseAfter
	}
	if opts.DeadAfter <= 0 {
		opts.DeadAfter = DefaultDeadAfter
	}
	if opts.DeadAfter < opts.PauseAfter {
		opts.DeadAfter = opts.PauseAfter
	}
	if opts.StatsInterval <= 0 {
		opts.StatsInterval = DefaultStatsInterval
	}
	if opts.WatchdogInterval <= 0 {
		opts.WatchdogInterval = DefaultWatchdogInterval
	}
	if opts.HandshakeSlots <= 0 {
		opts.HandshakeSlots = DefaultHandshakeSlots
	}
	if opts.PerIPHandshakeSlots <= 0 {
		opts.PerIPHandshakeSlots = DefaultPerIPHandshake
	}
	now := opts.Now
	m := &Manager{
		cfgProvider:  cfgProvider,
		hooks:        hooks,
		log:          opts.Logger,
		opts:         opts,
		now:          now,
		limiter:      auth.NewLimiter(now),
		acceptStopCh: make(chan struct{}),
		acceptDone:   make(chan struct{}),
		controls:     make(map[string]*Control),
		history:      make(map[string][]HistoryEvent),
		hsPerIP:      make(map[netip.Addr]int),
	}
	getCert := opts.GetCertificate
	if getCert == nil {
		getCert = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cfg := cfgProvider.CurrentConfig()
			if cfg == nil || cfg.Certificate == nil {
				return nil, errors.New("no TLS certificate configured")
			}
			return cfg.Certificate, nil
		}
	}
	m.tlsConfig = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: getCert,
	}
	return m
}

// Start opens the TCP4 TLS access listener and begins accepting connections.
func (m *Manager) Start() error {
	m.startOnce.Do(func() {
		addr := m.opts.ListenAddr
		if addr == "" {
			cfg := m.cfgProvider.CurrentConfig()
			if cfg == nil {
				m.startErr = errors.New("no configuration available")
				return
			}
			addr = cfg.ListenAddr.String()
		}
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			m.startErr = err
			return
		}
		tcpLn, ok := ln.(*net.TCPListener)
		if !ok {
			_ = ln.Close()
			m.startErr = errors.New("listener is not TCP")
			return
		}
		m.lnMu.Lock()
		m.ln = tcpLn
		m.lnMu.Unlock()
		m.started.Store(true)
		go m.acceptLoop()
	})
	return m.startErr
}

// Addr returns the bound access listener address (nil before Start).
func (m *Manager) Addr() net.Addr {
	m.lnMu.Lock()
	defer m.lnMu.Unlock()
	if m.ln == nil {
		return nil
	}
	return m.ln.Addr()
}

// Limiter exposes the per-IP authentication failure limiter.
func (m *Manager) Limiter() *auth.Limiter { return m.limiter }

// HandshakeSlotsInUse returns the number of occupied handshake slots.
func (m *Manager) HandshakeSlotsInUse() int {
	m.hsMu.Lock()
	defer m.hsMu.Unlock()
	return m.hsTotal
}

func (m *Manager) acquireHandshake(ip netip.Addr) bool {
	m.hsMu.Lock()
	defer m.hsMu.Unlock()
	if m.hsTotal >= m.opts.HandshakeSlots {
		return false
	}
	if m.hsPerIP[ip] >= m.opts.PerIPHandshakeSlots {
		return false
	}
	m.hsTotal++
	m.hsPerIP[ip]++
	return true
}

func (m *Manager) releaseHandshake(ip netip.Addr) {
	m.hsMu.Lock()
	defer m.hsMu.Unlock()
	if m.hsTotal > 0 {
		m.hsTotal--
	}
	if n := m.hsPerIP[ip]; n <= 1 {
		delete(m.hsPerIP, ip)
	} else {
		m.hsPerIP[ip] = n - 1
	}
}

func configureTCP(c *net.TCPConn) {
	_ = c.SetNoDelay(true)
	_ = c.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable:   true,
		Idle:     60 * time.Second,
		Interval: 15 * time.Second,
		Count:    3,
	})
}

func (m *Manager) acceptLoop() {
	defer close(m.acceptDone)
	backoff := 50 * time.Millisecond
	var lastLog time.Time
	for {
		raw, err := m.ln.AcceptTCP()
		if err != nil {
			select {
			case <-m.acceptStopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			now := m.now()
			if now.Sub(lastLog) >= 5*time.Second {
				m.log.Warn("accept_backoff", "event", "accept_backoff",
					"code", "ACCEPT_ERROR", "error", err.Error(), "backoffMs", backoff.Milliseconds())
				lastLog = now
			}
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-m.acceptStopCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			}
			backoff *= 2
			if backoff > time.Second {
				backoff = time.Second
			}
			continue
		}
		backoff = 50 * time.Millisecond
		select {
		case <-m.acceptStopCh:
			_ = raw.Close()
			return
		default:
		}
		if m.closing.Load() {
			_ = raw.Close()
			continue
		}
		ta, ok := raw.RemoteAddr().(*net.TCPAddr)
		if !ok {
			_ = raw.Close()
			continue
		}
		ip := ta.AddrPort().Addr().Unmap()
		if allowed, retry := m.limiter.Check(ip); !allowed {
			m.log.Warn("conn_rate_limited", "event", "conn_rate_limited",
				"peerIp", ip.String(), "code", "AUTH_COOLDOWN", "retryAfterMs", retry.Milliseconds())
			_ = raw.Close()
			continue
		}
		if !m.acquireHandshake(ip) {
			m.log.Warn("handshake_slots_full", "event", "handshake_slots_full",
				"peerIp", ip.String(), "code", "HANDSHAKE_LIMIT")
			_ = raw.Close()
			continue
		}
		m.wg.Add(1)
		go func(c *net.TCPConn, ip netip.Addr) {
			defer m.wg.Done()
			m.handleConn(c, ip)
		}(raw, ip)
	}
}

func (m *Manager) handleConn(raw *net.TCPConn, ip netip.Addr) {
	released := false
	release := func() {
		if !released {
			released = true
			m.releaseHandshake(ip)
		}
	}
	defer release()
	configureTCP(raw)

	tlsConn := tls.Server(raw, m.tlsConfig)
	hsCtx, cancel := context.WithTimeout(context.Background(), m.opts.HandshakeTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		m.log.Info("tls_handshake_failed", "event", "tls_handshake_failed",
			"peerIp", ip.String(), "code", "TLS_HANDSHAKE_FAILED", "error", err.Error())
		_ = raw.Close()
		return
	}
	if m.closing.Load() {
		_ = tlsConn.Close()
		return
	}

	// First frame must arrive within FirstFrameTimeout after handshake.
	_ = tlsConn.SetDeadline(time.Time{})
	_ = tlsConn.SetReadDeadline(time.Now().Add(m.opts.FirstFrameTimeout))
	h, err := protocol.ReadHeader(tlsConn)
	if err != nil {
		m.log.Info("first_frame_failed", "event", "first_frame_failed",
			"peerIp", ip.String(), "code", firstFrameErrorCode(err))
		_ = tlsConn.Close()
		return
	}
	var role protocol.Role
	switch h.Type {
	case protocol.TypeAuth, protocol.TypeProbe:
		role = protocol.ControlDevice
	case protocol.TypeBind:
		role = protocol.DataDevice
	default:
		m.log.Info("first_frame_rejected", "event", "first_frame_rejected",
			"peerIp", ip.String(), "type", h.Type.String(), "code", "PROTOCOL_ERROR")
		_ = tlsConn.Close()
		return
	}
	if err := protocol.ValidateForRole(role, h); err != nil {
		_ = tlsConn.Close()
		return
	}
	body, err := protocol.ReadBody(tlsConn, h)
	if err != nil {
		_ = tlsConn.Close()
		return
	}
	msg, err := protocol.DecodeBody(h.Type, body, h.RequestID)
	if err != nil {
		m.log.Info("first_frame_invalid", "event", "first_frame_invalid",
			"peerIp", ip.String(), "type", h.Type.String(), "code", protocol.ReasonOf(err),
			"error", err.Error())
		// A well-formed header with a non-zero requestId receives a generic
		// protocol error; never leak details before authentication.
		if h.RequestID != 0 {
			m.writeErrorDirect(tlsConn, h.RequestID, "PROTOCOL_ERROR", false)
		}
		_ = tlsConn.Close()
		return
	}
	// First frame validated: release the handshake slot before further work.
	release()
	_ = tlsConn.SetReadDeadline(time.Time{})

	switch msg := msg.(type) {
	case *protocol.Auth:
		if m.handleAuth(tlsConn, ip, msg) {
			// Control generation owns the connection and closes it via Shutdown.
			return
		}
		_ = tlsConn.Close()
	case *protocol.Probe:
		m.handleProbe(tlsConn, ip, msg)
		_ = tlsConn.Close()
	case *protocol.Bind:
		if m.closing.Load() {
			_ = tlsConn.Close()
			return
		}
		// Ownership of the TLS connection transfers to the session manager.
		go m.hooks.HandleBind(msg, tlsConn)
	}
}

func firstFrameErrorCode(err error) string {
	if errors.Is(err, io.EOF) {
		return "EOF"
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "FIRST_FRAME_TIMEOUT"
	}
	if r := protocol.ReasonOf(err); r != "" {
		return r
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "FIRST_FRAME_TIMEOUT"
	}
	return "READ_ERROR"
}

func (m *Manager) writeErrorDirect(conn *tls.Conn, reqID uint32, code string, retryable bool) {
	_ = conn.SetWriteDeadline(time.Now().Add(m.opts.AuthErrorTimeout))
	err := protocol.WriteFrame(conn, &protocol.ErrorMsg{ReqID: reqID, Code: code, Retryable: retryable})
	if err != nil {
		m.log.Info("error_frame_write_failed", "event", "error_frame_write_failed", "code", code, "error", err.Error())
	}
	_ = conn.SetWriteDeadline(time.Time{})
}

func (m *Manager) handleProbe(conn *tls.Conn, ip netip.Addr, p *protocol.Probe) {
	cfg := m.cfgProvider.CurrentConfig()
	var dev *config.Device
	ok := false
	if cfg != nil {
		dev, ok = cfg.Device(p.DeviceID)
	}
	if !ok || !dev.Enabled || !auth.VerifyToken(p.DeviceToken, dev.TokenHashes) {
		m.limiter.RecordFailure(ip)
		m.writeErrorDirect(conn, p.ReqID, "AUTH_FAILED", false)
		m.log.Info("auth_failed", "event", "auth_failed", "deviceId", p.DeviceID,
			"peerIp", ip.String(), "code", "AUTH_FAILED", "probe", true)
		m.noteHistory(HistoryEvent{At: m.now(), DeviceID: p.DeviceID, Kind: "auth_failed", Code: "AUTH_FAILED", PeerIP: ip.String()})
		return
	}
	m.limiter.RecordSuccess(ip)
	m.noteHistory(HistoryEvent{At: m.now(), DeviceID: p.DeviceID, Kind: "probe_ok", Code: "OK", Firmware: p.Firmware, PeerIP: ip.String()})
	limits := NegotiateLimits(cfg, dev, p.Capacity)
	_ = conn.SetWriteDeadline(time.Now().Add(m.opts.AuthErrorTimeout))
	err := protocol.WriteFrame(conn, &protocol.ProbeOK{ReqID: p.ReqID, Limits: limits})
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		m.log.Info("probe_write_failed", "event", "probe_write_failed",
			"deviceId", p.DeviceID, "peerIp", ip.String(), "error", err.Error())
		return
	}
	m.log.Info("probe_ok", "event", "probe_ok", "deviceId", p.DeviceID, "peerIp", ip.String())
}

func randomHex16() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is unrecoverable; fall back to a timestamp-based
		// value so the caller still gets a syntactically valid id.
		now := time.Now().UnixNano()
		for i := 0; i < 8; i++ {
			b[15-i] = byte(now >> (8 * i))
		}
	}
	return hex.EncodeToString(b)
}

// NegotiateLimits computes the effective limits from node config, device
// policy and the device's advertised capacity.
func NegotiateLimits(cfg *config.Config, dev *config.Device, capacity protocol.Capacity) protocol.Limits {
	minInt := func(vals ...int) int {
		m := vals[0]
		for _, v := range vals[1:] {
			if v < m {
				m = v
			}
		}
		return m
	}
	maxRules := minInt(dev.MaxRules, capacity.MaxRules)
	maxSessions := minInt(dev.MaxSessions, cfg.MaxSessions, capacity.MaxSessions)
	maxPending := minInt(dev.MaxPending, cfg.MaxPending, capacity.MaxPending, maxSessions)
	maxQueued := minInt(dev.MaxQueued, cfg.MaxQueued)
	if maxRules < 1 {
		maxRules = 1
	}
	if maxSessions < 1 {
		maxSessions = 1
	}
	if maxPending < 1 {
		maxPending = 1
	}
	if maxPending > maxSessions {
		maxPending = maxSessions
	}
	if maxQueued < 0 {
		maxQueued = 0
	}
	if maxQueued > maxSessions {
		maxQueued = maxSessions
	}
	limits := protocol.Limits{
		PortRanges:     append([][2]int(nil), dev.PortRanges...),
		SourceCidrs:    append([]string(nil), dev.SourceCidrs...),
		MaxRules:       maxRules,
		MaxSessions:    maxSessions,
		MaxPending:     maxPending,
		BandwidthKbps:  dev.BandwidthKbps,
		QueueTimeoutMs: cfg.QueueTimeoutMs,
		MaxQueued:      maxQueued,
	}
	return limits
}

func (m *Manager) handleAuth(conn *tls.Conn, ip netip.Addr, a *protocol.Auth) bool {
	if allowed, retry := m.limiter.Check(ip); !allowed {
		m.writeErrorDirect(conn, a.ReqID, "AUTH_FAILED", true)
		m.log.Info("auth_failed", "event", "auth_failed", "deviceId", a.DeviceID,
			"peerIp", ip.String(), "code", "AUTH_FAILED", "retryAfterMs", retry.Milliseconds())
		return false
	}
	cfg := m.cfgProvider.CurrentConfig()
	var dev *config.Device
	ok := false
	if cfg != nil {
		dev, ok = cfg.Device(a.DeviceID)
	}
	if !ok || !dev.Enabled || !auth.VerifyToken(a.DeviceToken, dev.TokenHashes) {
		m.limiter.RecordFailure(ip)
		m.writeErrorDirect(conn, a.ReqID, "AUTH_FAILED", false)
		m.log.Info("auth_failed", "event", "auth_failed", "deviceId", a.DeviceID,
			"peerIp", ip.String(), "code", "AUTH_FAILED")
		return false
	}
	now := m.now()
	var ctrl *Control
	var limits protocol.Limits
	busy, closing, authChanged := false, false, false
	// Registration loop: a stale existing generation is detached and cleaned
	// up synchronously before the new generation is installed, so old
	// listeners/ports are released before the device can send a new snapshot.
	for {
		var stale *Control
		m.registryMu.Lock()
		// Re-validate against the live config while holding the registry lock so
		// a concurrent reload (swap + ReconcileConfig) and an in-flight AUTH
		// cannot race into registering a revoked device or stale token.
		curCfg := m.cfgProvider.CurrentConfig()
		var curDev *config.Device
		curOK := false
		if curCfg != nil {
			curDev, curOK = curCfg.Device(a.DeviceID)
		}
		if !curOK || !curDev.Enabled || !auth.VerifyToken(a.DeviceToken, curDev.TokenHashes) {
			authChanged = true
		} else if m.closing.Load() {
			closing = true
		} else if existing := m.controls[a.DeviceID]; existing != nil && existing.healthyAt(now) {
			busy = true
		} else {
			if existing := m.controls[a.DeviceID]; existing != nil {
				delete(m.controls, a.DeviceID)
				existing.closing.Store(true)
				stale = existing
			}
			if stale == nil {
				limits = NegotiateLimits(curCfg, curDev, a.Capacity)
				controlID := randomHex16()
				ctrl = &Control{
					mgr:       m,
					deviceID:  a.DeviceID,
					controlID: controlID,
					conn:      conn,
					remoteIP:  ip,
					dev:       curDev,
					authCfg:   curCfg,
					limits:    limits,
					tokenHash: auth.HashToken(a.DeviceToken),
					createdAt: now,
					firmware:  a.Firmware,
					capacity:  a.Capacity,
					stopCh:    make(chan struct{}),
					wakeCh:    make(chan struct{}, 1),
				}
				ctrl.lastPing = now
				m.controls[a.DeviceID] = ctrl
				// Start control goroutines while holding the registry lock so
				// Manager.Close cannot race WaitGroup.Add against Wait.
				ctrl.start()
			}
		}
		m.registryMu.Unlock()
		if stale != nil {
			stale.Shutdown("STALE_REPLACED")
			continue
		}
		break
	}

	if authChanged {
		m.limiter.RecordFailure(ip)
		m.writeErrorDirect(conn, a.ReqID, "AUTH_FAILED", false)
		m.log.Info("auth_failed", "event", "auth_failed", "deviceId", a.DeviceID,
			"peerIp", ip.String(), "code", "AUTH_FAILED", "reason", "config_changed")
		m.noteHistory(HistoryEvent{At: m.now(), DeviceID: a.DeviceID, Kind: "auth_failed", Code: "AUTH_FAILED", Firmware: a.Firmware, PeerIP: ip.String()})
		return false
	}
	if closing {
		m.writeErrorDirect(conn, a.ReqID, "SHUTTING_DOWN", true)
		m.log.Info("auth_rejected", "event", "auth_rejected", "deviceId", a.DeviceID,
			"peerIp", ip.String(), "code", "SHUTTING_DOWN")
		return false
	}
	if busy {
		m.writeErrorDirect(conn, a.ReqID, "DEVICE_BUSY", true)
		m.log.Info("auth_busy", "event", "auth_busy", "deviceId", a.DeviceID,
			"peerIp", ip.String(), "code", "DEVICE_BUSY")
		m.noteHistory(HistoryEvent{At: m.now(), DeviceID: a.DeviceID, Kind: "auth_busy", Code: "DEVICE_BUSY", Firmware: a.Firmware, PeerIP: ip.String()})
		return false
	}
	m.limiter.RecordSuccess(ip)
	m.noteHistory(HistoryEvent{
		At: m.now(), DeviceID: a.DeviceID, Kind: "auth_ok", ControlID: ctrl.controlID,
		Code: "OK", Firmware: a.Firmware, PeerIP: ip.String(),
	})

	controlID := ctrl.controlID
	ack := &protocol.AuthOK{
		ReqID:        a.ReqID,
		ControlID:    controlID,
		HeartbeatSec: 15,
		DeadSec:      45,
		Limits:       limits,
	}
	if !ctrl.enqueueMessage(ack, true) {
		ctrl.Shutdown("QUEUE_FULL")
		return true
	}
	m.log.Info("control_auth_ok", "event", "control_auth_ok",
		"deviceId", a.DeviceID, "controlId", controlID, "peerIp", ip.String(),
		"firmware", a.Firmware, "maxRules", limits.MaxRules, "maxSessions", limits.MaxSessions,
		"maxPending", limits.MaxPending, "maxQueued", limits.MaxQueued,
		"bandwidthKbps", limits.BandwidthKbps)

	m.readControlLoop(ctrl)
	return true
}

func (m *Manager) readControlLoop(c *Control) {
	for {
		h, err := protocol.ReadHeader(c.conn)
		if err != nil {
			if c.closing.Load() {
				return
			}
			if errors.Is(err, io.EOF) {
				c.Shutdown("EOF")
				return
			}
			if protocol.ReasonOf(err) != "" {
				// Unknown type/bad magic/version/length: close immediately and
				// never guess the next frame boundary.
				c.Shutdown("PROTOCOL_ERROR")
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				c.Shutdown("READ_TIMEOUT")
				return
			}
			c.Shutdown("READ_ERROR")
			return
		}
		if err := protocol.ValidateForRole(protocol.ControlDevice, h); err != nil {
			// Illegal direction or requestId: never reply with an invalid
			// requestId; close the connection immediately.
			c.Shutdown("PROTOCOL_ERROR")
			return
		}
		body, err := protocol.ReadBody(c.conn, h)
		if err != nil {
			c.Shutdown("TRUNCATED")
			return
		}
		msg, err := protocol.DecodeBody(h.Type, body, h.RequestID)
		if err != nil {
			c.FailWithError(h.RequestID, "PROTOCOL_ERROR", false, "PROTOCOL_ERROR")
			return
		}
		switch msg := msg.(type) {
		case *protocol.Ping:
			c.touchPing()
			if !c.enqueuePong(msg.ReqID) {
				return
			}
		case *protocol.RuleSync:
			if m.hooks != nil {
				m.hooks.HandleRuleSync(c, msg, body, h.RequestID)
			}
		case *protocol.OpenError:
			if m.hooks != nil {
				m.hooks.HandleOpenError(c, msg.SessionID, msg.Code)
			}
		case *protocol.Cancel:
			if m.hooks != nil {
				m.hooks.HandleCancel(c, msg.SessionID, msg.Code)
			}
		default:
			// AUTH/PROBE after the first frame are illegal on an established
			// control connection.
			c.FailWithError(h.RequestID, "PROTOCOL_ERROR", false, "PROTOCOL_ERROR")
			return
		}
		if c.closeRequested.Load() {
			return
		}
		if c.closing.Load() {
			return
		}
	}
}

func (m *Manager) detachControl(c *Control) {
	m.registryMu.Lock()
	if cur := m.controls[c.deviceID]; cur == c {
		delete(m.controls, c.deviceID)
	}
	m.registryMu.Unlock()
}

// ControlByDevice returns the current control generation for a device, if any.
func (m *Manager) ControlByDevice(deviceID string) *Control {
	m.registryMu.Lock()
	defer m.registryMu.Unlock()
	return m.controls[deviceID]
}

// Controls returns all current control generations.
func (m *Manager) Controls() []*Control {
	m.registryMu.Lock()
	defer m.registryMu.Unlock()
	out := make([]*Control, 0, len(m.controls))
	for _, c := range m.controls {
		out = append(out, c)
	}
	return out
}

func sameDevicePolicy(a, b *config.Device) bool {
	if a == nil || b == nil {
		return false
	}
	if a.MaxRules != b.MaxRules || a.MaxSessions != b.MaxSessions || a.MaxPending != b.MaxPending ||
		a.MaxQueued != b.MaxQueued || a.BandwidthKbps != b.BandwidthKbps {
		return false
	}
	if len(a.PortRanges) != len(b.PortRanges) {
		return false
	}
	for i := range a.PortRanges {
		if a.PortRanges[i] != b.PortRanges[i] {
			return false
		}
	}
	if len(a.SourceCidrs) != len(b.SourceCidrs) {
		return false
	}
	for i := range a.SourceCidrs {
		if a.SourceCidrs[i] != b.SourceCidrs[i] {
			return false
		}
	}
	return true
}

func containsHash(hashes []string, h string) bool {
	for _, x := range hashes {
		if x == h {
			return true
		}
	}
	return false
}

// ReconcileConfig applies a new config snapshot to online controls. Controls
// whose device was removed, disabled, whose authenticating token hash was
// removed, or whose policy limits changed are revoked; adding/removing unused
// backup token hashes keeps the control online.
func (m *Manager) ReconcileConfig(newCfg *config.Config) (kept, revoked int) {
	m.registryMu.Lock()
	var toRevoke []*Control
	for id, c := range m.controls {
		dev, ok := newCfg.Device(id)
		keep := ok && dev.Enabled && containsHash(dev.TokenHashes, c.tokenHash) && sameDevicePolicy(c.dev, dev)
		if keep {
			// Policy is identical; update the token-hash list snapshot so
			// future reconciles compare against the current policy object.
			kept++
		} else {
			// Block admissions immediately before async cleanup.
			c.closing.Store(true)
			toRevoke = append(toRevoke, c)
		}
	}
	m.registryMu.Unlock()
	for _, c := range toRevoke {
		c.Shutdown("AUTH_REVOKED")
	}
	return kept, len(toRevoke)
}

// StopAccepting stops accepting new TLS connections (including new data BIND
// connections) while leaving existing control generations and sessions alive.
func (m *Manager) StopAccepting() {
	m.stopAcceptOnce.Do(func() {
		close(m.acceptStopCh)
		m.lnMu.Lock()
		if m.ln != nil {
			_ = m.ln.Close()
		}
		m.lnMu.Unlock()
	})
	if m.started.Load() {
		<-m.acceptDone
	}
}

// Close stops the access listener, shuts down all control generations and
// waits for connection/control goroutines to finish.
func (m *Manager) Close() {
	m.closeOnce.Do(func() {
		m.StopAccepting()
		m.registryMu.Lock()
		m.closing.Store(true)
		ctrls := make([]*Control, 0, len(m.controls))
		for _, c := range m.controls {
			ctrls = append(ctrls, c)
		}
		m.registryMu.Unlock()
		for _, c := range ctrls {
			c.Shutdown("SHUTDOWN")
		}
		m.wg.Wait()
		m.controlWG.Wait()
	})
}
