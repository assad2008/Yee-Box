// Package device manages the TLS access listener, device control connections
// (AUTH/PROBE/PING/RULE_SYNC), the per-device registry and control send
// queues with reserved critical slots.
package device

import (
	"crypto/tls"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"yeebox/server/internal/config"
	"yeebox/server/internal/protocol"
)

const (
	// ControlQueueSize is the total control send queue capacity.
	ControlQueueSize = 32
	// ReservedCriticalSlots is the number of queue slots kept for critical
	// frames (PONG, RULE_RESULT, RULE_DOWN, CANCEL, ERROR).
	ReservedCriticalSlots = 8
	// NormalQueueLimit is the maximum number of non-critical frames queued.
	NormalQueueLimit = ControlQueueSize - ReservedCriticalSlots
)

// StatsSnapshot is the per-control data returned to the STATS sender.
type StatsSnapshot struct {
	Queued        int
	Pending       int
	Active        int
	QueueTimeouts uint64
	QuotaDrops    uint64
	ACLDrops      uint64
	PairTimeouts  uint64
}

// Hooks connects the device manager to the rule/session application layer.
type Hooks interface {
	// HandleRuleSync processes a RULE_SYNC snapshot serially on the control
	// reader goroutine. It is responsible for enqueuing RULE_RESULT or a fatal
	// ERROR (via Control.FailWithError).
	HandleRuleSync(c *Control, req *protocol.RuleSync, rawBody []byte, reqID uint32)
	// HandleBind takes ownership of the data TLS connection after a valid BIND
	// first frame.
	HandleBind(b *protocol.Bind, conn *tls.Conn)
	// HandleOpenError fails a pending session reported by the device.
	HandleOpenError(c *Control, sessionID, code string)
	// HandleCancel terminates a session reported by the device.
	HandleCancel(c *Control, sessionID, code string)
	// HandleControlClosed runs synchronously during control cleanup: remove
	// rules/listeners and cancel sessions belonging to this generation.
	HandleControlClosed(c *Control)
	// OnControlPaused is called once when heartbeat silence passes the pause
	// threshold (queues are dropped; active sessions continue).
	OnControlPaused(c *Control)
	// Stats returns gauges and cumulative counters for a control generation.
	Stats(c *Control) StatsSnapshot
}

// ConfigProvider returns the currently active immutable config snapshot.
type ConfigProvider interface {
	CurrentConfig() *config.Config
}

// CertProvider supplies the current TLS certificate for new handshakes.
type CertProvider func(*tls.ClientHelloInfo) (*tls.Certificate, error)

// Options configures the device manager. Zero values select production
// defaults from the design document.
type Options struct {
	Logger              *slog.Logger
	ListenAddr          string
	GetCertificate      CertProvider
	HandshakeTimeout    time.Duration // 5s
	FirstFrameTimeout   time.Duration // 3s
	AuthErrorTimeout    time.Duration // 3s
	WriteTimeout        time.Duration // 5s control write blocking limit
	PauseAfter          time.Duration // 30s without PING pauses dispatch (legacy)
	DeadAfter           time.Duration // 45s without PING closes generation (legacy)
	DomainPauseAfter    time.Duration // 60s without PING pauses dispatch (domain)
	DomainDeadAfter     time.Duration // 90s without PING closes generation (domain)
	ReportInterval      time.Duration // heartbeat persistence batch interval (30s)
	StatsInterval       time.Duration // 10s
	WatchdogInterval    time.Duration // heartbeat checker tick
	HandshakeSlots      int           // 16 global
	PerIPHandshakeSlots int           // 4 per IP
	Now                 func() time.Time

	// Domain mode binding/heartbeat persistence hooks (backed by SQLite).
	DomainBind           func(internalID, deviceID string, now time.Time) error
	DomainBindAuthorized func(internalID, deviceID, tokenHash string, now time.Time) error
	DomainBoundID        func(internalID string) (string, bool, error)
	DomainDeviceIDTaken  func(deviceID string) (bool, error)
	DomainPersistReports func(map[string]time.Time) error
	DomainLastReported   func(internalID string) (time.Time, bool)
}

type queuedFrame struct {
	data        []byte
	critical    bool
	kind        frameKind
	closeAfter  bool
	closeReason string
}

type frameKind int

const (
	frameOther frameKind = iota
	frameStats
	framePong
	frameRuleResult
	frameRuleDown
	frameCancel
	frameError
)

func frameKindOf(msg protocol.Message) frameKind {
	switch msg.(type) {
	case *protocol.Stats:
		return frameStats
	case *protocol.Pong:
		return framePong
	case *protocol.RuleResult:
		return frameRuleResult
	case *protocol.RuleDown:
		return frameRuleDown
	case *protocol.Cancel:
		return frameCancel
	case *protocol.ErrorMsg:
		return frameError
	}
	return frameOther
}

// Control is one authenticated device control generation.
type Control struct {
	mgr        *Manager
	deviceID   string // management/config device id (registry key)
	internalID string
	reportedID string // protocol deviceId reported in AUTH
	domainMode bool
	pauseAfter time.Duration
	deadAfter  time.Duration
	controlID  string
	conn       *tls.Conn
	remoteIP   netip.Addr
	dev        *config.Device
	authCfg    *config.Config
	limits     protocol.Limits
	tokenHash  string
	createdAt  time.Time
	firmware   string
	capacity   protocol.Capacity

	reasonMu    sync.Mutex
	closeReason string

	closing        atomic.Bool
	closeRequested atomic.Bool
	closeOnce      sync.Once
	stopCh         chan struct{}

	hbMu           sync.Mutex
	lastPing       time.Time
	pausedNotified bool

	qmu         sync.Mutex
	queue       []queuedFrame
	queueClosed bool
	wakeCh      chan struct{}

	seq atomic.Uint32
	wg  sync.WaitGroup // writer, watchdog, stats goroutines
}

// ControlID returns the 32-hex generation identifier.
func (c *Control) ControlID() string { return c.controlID }

// DeviceID returns the owning management device id.
func (c *Control) DeviceID() string { return c.deviceID }

// InternalID returns the stable server-side device identity.
func (c *Control) InternalID() string { return c.internalID }

// ReportedDeviceID returns the 16-character device id reported by firmware
// (empty for legacy controls).
func (c *Control) ReportedDeviceID() string { return c.reportedID }

// DomainMode reports whether this control uses the domain-mode protocol.
func (c *Control) DomainMode() bool { return c.domainMode }

// RemoteIP returns the peer IP of the control connection.
func (c *Control) RemoteIP() netip.Addr { return c.remoteIP }

// Limits returns a copy of the negotiated limits.
func (c *Control) Limits() protocol.Limits {
	l := c.limits
	l.PortRanges = append([][2]int(nil), l.PortRanges...)
	l.SourceCidrs = append([]string(nil), l.SourceCidrs...)
	return l
}

// TokenHash returns the SHA-256 hex digest of the token used to authenticate
// this control generation.
func (c *Control) TokenHash() string { return c.tokenHash }

// DevicePolicy returns the device policy snapshot used at authentication.
func (c *Control) DevicePolicy() *config.Device { return c.dev }

// CreatedAt returns the control generation start time.
func (c *Control) CreatedAt() time.Time { return c.createdAt }

// Firmware returns the firmware version reported at AUTH.
func (c *Control) Firmware() string { return c.firmware }

// Capacity returns the device capacity advertised at AUTH.
func (c *Control) Capacity() protocol.Capacity { return c.capacity }

// LastPing returns the time of the last valid PING (or authentication).
func (c *Control) LastPing() time.Time { return c.lastPingTime() }

// Paused reports whether heartbeat silence has passed the dispatch pause
// threshold while the generation is still alive.
func (c *Control) Paused() bool {
	if !c.Active() {
		return false
	}
	now := c.mgr.now()
	last := c.lastPingTime()
	return now.Sub(last) >= c.pauseAfter
}

// CloseReason returns the recorded shutdown reason (empty while active).
func (c *Control) CloseReason() string {
	c.reasonMu.Lock()
	defer c.reasonMu.Unlock()
	return c.closeReason
}

// Active reports whether the generation is current and not closing or about
// to close after a fatal ERROR.
func (c *Control) Active() bool {
	return !c.closing.Load() && !c.closeRequested.Load()
}

// AdmissionAllowed reports whether the control is active and heartbeats are
// healthy (not paused).
func (c *Control) AdmissionAllowed() bool {
	if !c.Active() {
		return false
	}
	c.hbMu.Lock()
	last := c.lastPing
	c.hbMu.Unlock()
	return c.mgr.now().Sub(last) < c.pauseAfter
}

func (c *Control) lastPingTime() time.Time {
	c.hbMu.Lock()
	defer c.hbMu.Unlock()
	return c.lastPing
}

func (c *Control) healthyAt(now time.Time) bool {
	if c.closing.Load() || c.closeRequested.Load() {
		return false
	}
	c.hbMu.Lock()
	last := c.lastPing
	c.hbMu.Unlock()
	return now.Sub(last) < c.deadAfter
}

func (c *Control) touchPing() {
	now := c.mgr.now()
	c.hbMu.Lock()
	c.lastPing = now
	c.pausedNotified = false
	c.hbMu.Unlock()
	if c.internalID != "" && c.domainMode && !c.closing.Load() && !c.closeRequested.Load() {
		c.mgr.noteReport(c.internalID, now)
	}
}

func (c *Control) enqueueFrame(frame []byte, kind frameKind, critical bool, closeAfter bool, closeReason string) bool {
	c.qmu.Lock()
	if c.closing.Load() || c.queueClosed {
		c.qmu.Unlock()
		return false
	}
	limit := NormalQueueLimit
	if critical {
		limit = ControlQueueSize
	}
	if len(c.queue) >= limit {
		c.qmu.Unlock()
		return false
	}
	c.queue = append(c.queue, queuedFrame{
		data:        frame,
		critical:    critical,
		kind:        kind,
		closeAfter:  closeAfter,
		closeReason: closeReason,
	})
	c.qmu.Unlock()
	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
	return true
}

func (c *Control) enqueueMessage(msg protocol.Message, critical bool) bool {
	frame, err := protocol.EncodeFrame(msg)
	if err != nil {
		c.mgr.log.Error("control_encode_failed", "event", "control_encode_failed",
			"deviceId", c.deviceID, "controlId", c.controlID, "type", msg.FrameType().String())
		return false
	}
	return c.enqueueFrame(frame, frameKindOf(msg), critical, false, "")
}

// EnqueueOpen enqueues a normal-priority OPEN event. It returns false when no
// normal queue slot is available; reserved critical slots are never consumed.
func (c *Control) EnqueueOpen(open *protocol.Open) bool {
	if !c.Active() {
		return false
	}
	return c.enqueueMessage(open, false)
}

// EnqueueCancel enqueues a critical CANCEL event. A critical enqueue failure
// disconnects the control generation as required by section 7.1.
func (c *Control) EnqueueCancel(sessionID, code string) bool {
	ok := c.enqueueMessage(&protocol.Cancel{SessionID: sessionID, Code: code}, true)
	if !ok {
		go c.Shutdown("QUEUE_FULL")
	}
	return ok
}

// enqueuePong enqueues a critical PONG.
func (c *Control) enqueuePong(reqID uint32) bool {
	ok := c.enqueueMessage(&protocol.Pong{ReqID: reqID}, true)
	if !ok {
		go c.Shutdown("QUEUE_FULL")
	}
	return ok
}

// EnqueueRuleResult enqueues a critical RULE_RESULT response.
func (c *Control) EnqueueRuleResult(reqID, rev uint32, results []protocol.RuleResultItem) bool {
	cp := make([]protocol.RuleResultItem, len(results))
	copy(cp, results)
	ok := c.enqueueMessage(&protocol.RuleResult{ReqID: reqID, Rev: rev, Results: cp}, true)
	if !ok {
		go c.Shutdown("QUEUE_FULL")
	}
	return ok
}

// EnqueueRuleDown enqueues a critical RULE_DOWN event.
func (c *Control) EnqueueRuleDown(ruleID string, gen uint32, code string) bool {
	ok := c.enqueueMessage(&protocol.RuleDown{ControlID: c.controlID, RuleID: ruleID, Gen: gen, Code: code}, true)
	if !ok {
		go c.Shutdown("QUEUE_FULL")
	}
	return ok
}

// EnqueueStats coalesces STATS frames: if an unsent STATS is already queued it
// is replaced in place, otherwise it is appended if a normal slot is free, and
// silently dropped when the queue is busy. It never disconnects the control.
func (c *Control) EnqueueStats(msg *protocol.Stats) bool {
	frame, err := protocol.EncodeFrame(msg)
	if err != nil {
		return false
	}
	c.qmu.Lock()
	if c.closing.Load() || c.queueClosed {
		c.qmu.Unlock()
		return false
	}
	for i := range c.queue {
		if c.queue[i].kind == frameStats {
			c.queue[i].data = frame
			c.qmu.Unlock()
			select {
			case c.wakeCh <- struct{}{}:
			default:
			}
			return true
		}
	}
	if len(c.queue) >= NormalQueueLimit {
		c.qmu.Unlock()
		return false
	}
	c.queue = append(c.queue, queuedFrame{data: frame, kind: frameStats, critical: false})
	c.qmu.Unlock()
	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
	return true
}

// FailWithError enqueues a critical ERROR response and closes the control
// generation right after it is written. The reader should stop processing
// further frames.
func (c *Control) FailWithError(reqID uint32, code string, retryable bool, reason string) {
	c.closeRequested.Store(true)
	frame, err := protocol.EncodeFrame(&protocol.ErrorMsg{ReqID: reqID, Code: code, Retryable: retryable})
	if err != nil {
		go c.Shutdown(reason)
		return
	}
	if !c.enqueueFrame(frame, frameError, true, true, reason) {
		go c.Shutdown(reason)
	}
}

func (c *Control) popFrame() (queuedFrame, bool) {
	c.qmu.Lock()
	defer c.qmu.Unlock()
	if c.closing.Load() || c.queueClosed || len(c.queue) == 0 {
		return queuedFrame{}, false
	}
	f := c.queue[0]
	c.queue[0] = queuedFrame{}
	c.queue = c.queue[1:]
	return f, true
}

func (c *Control) start() {
	c.mgr.controlWG.Add(3)
	c.wg.Add(3)
	go func() {
		defer c.mgr.controlWG.Done()
		defer c.wg.Done()
		c.writerLoop()
	}()
	go func() {
		defer c.mgr.controlWG.Done()
		defer c.wg.Done()
		c.watchdogLoop()
	}()
	go func() {
		defer c.mgr.controlWG.Done()
		defer c.wg.Done()
		c.statsLoop()
	}()
}

func (c *Control) writerLoop() {
	for {
		select {
		case <-c.stopCh:
			return
		default:
		}
		f, ok := c.popFrame()
		if !ok {
			select {
			case <-c.stopCh:
				return
			case <-c.wakeCh:
				continue
			}
		}
		_ = c.conn.SetWriteDeadline(time.Now().Add(c.mgr.opts.WriteTimeout))
		err := protocol.WriteAll(c.conn, f.data)
		if err != nil {
			c.mgr.log.Warn("control_write_failed", "event", "control_write_failed",
				"deviceId", c.deviceID, "controlId", c.controlID, "code", "WRITE_ERROR",
				"error", err.Error())
			c.Shutdown("WRITE_ERROR")
			return
		}
		_ = c.conn.SetWriteDeadline(time.Time{})
		if f.closeAfter {
			c.Shutdown(f.closeReason)
			return
		}
	}
}

func (c *Control) watchdogLoop() {
	interval := c.mgr.opts.WatchdogInterval
	if interval <= 0 {
		interval = 200 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
		}
		now := c.mgr.now()
		c.hbMu.Lock()
		last := c.lastPing
		paused := c.pausedNotified
		c.hbMu.Unlock()
		since := now.Sub(last)
		if since >= c.deadAfter {
			c.mgr.log.Warn("heartbeat_timeout", "event", "heartbeat_timeout",
				"deviceId", c.deviceID, "controlId", c.controlID,
				"code", "HEARTBEAT_TIMEOUT", "durationMs", since.Milliseconds())
			c.Shutdown("HEARTBEAT_TIMEOUT")
			return
		}
		if since >= c.pauseAfter && !paused {
			c.hbMu.Lock()
			c.pausedNotified = true
			c.hbMu.Unlock()
			c.mgr.log.Warn("control_paused", "event", "control_paused",
				"deviceId", c.deviceID, "controlId", c.controlID,
				"code", "HEARTBEAT_PAUSED", "durationMs", since.Milliseconds())
			if c.mgr.hooks != nil {
				c.mgr.hooks.OnControlPaused(c)
			}
		}
	}
}

func (c *Control) statsLoop() {
	interval := c.mgr.opts.StatsInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
		}
		if c.closing.Load() || c.closeRequested.Load() {
			continue
		}
		var snap StatsSnapshot
		if c.mgr.hooks != nil {
			snap = c.mgr.hooks.Stats(c)
		}
		seq := c.seq.Add(1)
		c.EnqueueStats(&protocol.Stats{
			ControlID:     c.controlID,
			Seq:           seq,
			Queued:        snap.Queued,
			Pending:       snap.Pending,
			Active:        snap.Active,
			QueueTimeouts: snap.QueueTimeouts,
			QuotaDrops:    snap.QuotaDrops,
			ACLDrops:      snap.ACLDrops,
			PairTimeouts:  snap.PairTimeouts,
		})
	}
}

// Shutdown closes this control generation exactly once: it stops admissions,
// detaches from the registry if still current, invokes cleanup hooks, closes
// the TLS connection and lets the writer/watchdog/stats goroutines exit.
func (c *Control) Shutdown(reason string) {
	c.closeOnce.Do(func() {
		c.closing.Store(true)
		c.reasonMu.Lock()
		c.closeReason = reason
		c.reasonMu.Unlock()
		close(c.stopCh)
		c.qmu.Lock()
		c.queueClosed = true
		c.queue = nil
		c.qmu.Unlock()
		c.mgr.detachControl(c)
		if c.mgr.hooks != nil {
			c.mgr.hooks.HandleControlClosed(c)
		}
		_ = c.conn.SetDeadline(time.Now())
		_ = c.conn.Close()
		c.mgr.flushReportNow(c.internalID)
		c.mgr.log.Info("control_closed", "event", "control_closed",
			"deviceId", c.deviceID, "controlId", c.controlID,
			"code", reason, "durationMs", c.mgr.now().Sub(c.createdAt).Milliseconds())
		c.mgr.noteHistory(HistoryEvent{
			At: c.mgr.now(), DeviceID: c.deviceID, Kind: "control_closed",
			ControlID: c.controlID, Code: reason, Firmware: c.firmware,
		})
	})
}
