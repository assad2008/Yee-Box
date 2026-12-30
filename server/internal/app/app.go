// Package app wires the YeeBox node together: config, TLS access listener,
// device registry, dynamic rule listeners, session admission and graceful
// reload/shutdown.
package app

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"yeebox/server/internal/config"
	"yeebox/server/internal/device"
	"yeebox/server/internal/listener"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/session"
)

// Options configures the app. Zero durations use production defaults from the
// design document; tests override them with short values.
type Options struct {
	Logger *slog.Logger
	// ListenAddr overrides cfg.Listen when non-empty (used by tests with
	// "127.0.0.1:0").
	ListenAddr string
	// BusinessListen overrides cfg.BusinessListen when non-empty (tests may use
	// "127.0.0.1:0"). It is bound in addition to cfg when set.
	BusinessListen string

	HandshakeTimeout    time.Duration
	FirstFrameTimeout   time.Duration
	AuthErrorTimeout    time.Duration
	ControlWriteTimeout time.Duration
	PauseAfter          time.Duration
	DeadAfter           time.Duration
	DomainPauseAfter    time.Duration
	DomainDeadAfter     time.Duration
	ReportInterval      time.Duration
	StatsInterval       time.Duration
	WatchdogInterval    time.Duration
	HandshakeSlots      int
	PerIPHandshakeSlots int

	PairTimeout       time.Duration
	BindReadyTimeout  time.Duration
	RelayWriteTimeout time.Duration
	RelayDrainTimeout time.Duration

	// DrainTimeout bounds how long graceful shutdown waits for active paired
	// sessions to finish (default 10s).
	DrainTimeout time.Duration
	DrainPoll    time.Duration

	Now func() time.Time
}

// App is the assembled YeeBox server node.
type App struct {
	opts Options
	log  *slog.Logger
	now  func() time.Time

	cfg atomic.Pointer[config.Config]

	devices   *device.Manager
	sessions  *session.Manager
	listeners *listener.Manager

	routerMu     sync.Mutex
	snaps        map[string]*controlSnapshot
	shuttingDown atomic.Bool
	engine       atomic.Pointer[policy.Engine]

	domainMu   sync.RWMutex
	domains    DomainStore
	memDomains *memoryDomainStore

	pauseMu      sync.RWMutex
	domainPaused map[string]bool

	ownerMu      sync.RWMutex
	domainOwners map[string]domainOwner

	routeMu sync.RWMutex
	routes  map[string]*domainRoute

	businessMu  sync.Mutex
	businessSrv *http.Server
	businessLn  net.Listener

	upstreamRoots *x509.CertPool

	reloadMu     sync.Mutex
	shutdownOnce sync.Once
}

// New builds the application from a validated config snapshot.
func New(cfg *config.Config, opts Options) (*App, error) {
	if cfg == nil {
		return nil, errors.New("app: nil config")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.DrainTimeout <= 0 {
		opts.DrainTimeout = 10 * time.Second
	}
	if opts.DrainPoll <= 0 {
		opts.DrainPoll = 20 * time.Millisecond
	}
	a := &App{
		opts:         opts,
		log:          opts.Logger,
		now:          opts.Now,
		snaps:        make(map[string]*controlSnapshot),
		routes:       make(map[string]*domainRoute),
		domainPaused: make(map[string]bool),
		domainOwners: make(map[string]domainOwner),
	}
	a.memDomains = newMemoryDomainStore()
	if cfg.UpstreamCAFile != "" {
		pem, err := os.ReadFile(cfg.UpstreamCAFile)
		if err != nil {
			return nil, fmt.Errorf("upstreamCaFile: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("upstreamCaFile: no valid certificates in %s", cfg.UpstreamCAFile)
		}
		a.upstreamRoots = pool
	}
	a.cfg.Store(cfg)

	a.sessions = session.NewManager(a, session.Options{
		PairTimeout:      opts.PairTimeout,
		BindReadyTimeout: opts.BindReadyTimeout,
		WriteTimeout:     opts.RelayWriteTimeout,
		DrainTimeout:     opts.RelayDrainTimeout,
		Now:              opts.Now,
		Logger:           a.log,
	})
	a.listeners = listener.NewManager(cfg.SumMaxRules(), a.log)
	a.listeners.SetOnAccept(a.onAccept)
	a.listeners.SetOnFailure(a.onListenerFailure)
	a.sessions.SetAdmissionHook(a)
	a.devices = device.NewManager(a, a, device.Options{
		Logger:              a.log,
		ListenAddr:          opts.ListenAddr,
		GetCertificate:      a.getCertificate,
		HandshakeTimeout:    opts.HandshakeTimeout,
		FirstFrameTimeout:   opts.FirstFrameTimeout,
		AuthErrorTimeout:    opts.AuthErrorTimeout,
		WriteTimeout:        opts.ControlWriteTimeout,
		PauseAfter:          opts.PauseAfter,
		DeadAfter:           opts.DeadAfter,
		DomainPauseAfter:    opts.DomainPauseAfter,
		DomainDeadAfter:     opts.DomainDeadAfter,
		ReportInterval:      opts.ReportInterval,
		StatsInterval:       opts.StatsInterval,
		WatchdogInterval:    opts.WatchdogInterval,
		HandshakeSlots:      opts.HandshakeSlots,
		PerIPHandshakeSlots: opts.PerIPHandshakeSlots,
		Now:                 opts.Now,
		DomainBind: func(internalID, deviceID string, now time.Time) error {
			return a.domainRegistry().BindDevice(internalID, deviceID, now)
		},
		DomainBindAuthorized: func(internalID, deviceID, tokenHash string, now time.Time) error {
			reg := a.domainRegistry()
			if ab, ok := reg.(authorizedDomainBinder); ok {
				return ab.BindDeviceAuthorized(internalID, deviceID, tokenHash, now)
			}
			return reg.BindDevice(internalID, deviceID, now)
		},
		DomainBoundID: func(internalID string) (string, bool, error) {
			b, ok, err := a.domainRegistry().BindingByInternal(internalID)
			return b.DeviceID, ok, err
		},
		DomainDeviceIDTaken: func(deviceID string) (bool, error) {
			_, ok, err := a.domainRegistry().BindingByDeviceID(deviceID)
			return ok, err
		},
		DomainPersistReports: func(updates map[string]time.Time) error {
			return a.domainRegistry().UpdateLastReportedBatch(updates)
		},
		DomainLastReported: func(internalID string) (time.Time, bool) {
			b, ok, err := a.domainRegistry().BindingByInternal(internalID)
			if err != nil || !ok || b.LastReportedAt == "" {
				return time.Time{}, false
			}
			t, err := policy.ParseTime(b.LastReportedAt)
			if err != nil {
				return time.Time{}, false
			}
			return t, true
		},
	})
	return a, nil
}

// Start opens the TLS access listener and optional business HTTP listener.
func (a *App) Start() error {
	if err := a.devices.Start(); err != nil {
		return err
	}
	if err := a.startBusiness(); err != nil {
		a.devices.Close()
		return err
	}
	return nil
}

// Addr returns the bound access listener address.
func (a *App) Addr() net.Addr {
	return a.devices.Addr()
}

// CurrentConfig implements device.ConfigProvider.
func (a *App) CurrentConfig() *config.Config {
	return a.cfg.Load()
}

// NodeLimits implements session.LimitsProvider using the live config so that
// lowered node quotas restrict new admissions immediately.
func (a *App) NodeLimits() session.NodeLimits {
	cfg := a.cfg.Load()
	if cfg == nil {
		return session.NodeLimits{}
	}
	return session.NodeLimits{
		MaxSessions:    cfg.MaxSessions,
		MaxPending:     cfg.MaxPending,
		MaxQueued:      cfg.MaxQueued,
		QueueTimeoutMs: cfg.QueueTimeoutMs,
	}
}

func (a *App) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cfg := a.cfg.Load()
	if cfg == nil || cfg.Certificate == nil {
		return nil, errors.New("no TLS certificate configured")
	}
	return cfg.Certificate, nil
}

// Reload reads, validates and atomically applies a candidate config. On any
// error the old config remains active and reload_failed is logged.
func (a *App) Reload(path string) error {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	fail := func(err error) error {
		a.log.Error("reload_failed", "event", "reload_failed", "error", err.Error())
		return err
	}
	if a.shuttingDown.Load() {
		return fail(errors.New("server is shutting down"))
	}
	newCfg, err := config.Load(path)
	if err != nil {
		return fail(err)
	}
	if err := a.applyConfigLocked(newCfg); err != nil {
		return fail(err)
	}
	return nil
}

// ApplyConfig atomically applies an already validated effective config (used
// by the managed policy controller). On error the old config stays active.
func (a *App) ApplyConfig(newCfg *config.Config) error {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	if a.shuttingDown.Load() {
		return errors.New("server is shutting down")
	}
	if newCfg == nil {
		return errors.New("app: nil config")
	}
	return a.applyConfigLocked(newCfg)
}

func (a *App) applyConfigLocked(newCfg *config.Config) error {
	old := a.cfg.Load()
	if old == nil {
		return errors.New("no active config")
	}
	if newCfg.ListenAddr != old.ListenAddr {
		return fmt.Errorf("listen address changed from %s to %s: restart required", old.ListenAddr, newCfg.ListenAddr)
	}
	// Atomic swap: new handshakes use the new certificate and new admissions /
	// AUTH use the new config immediately.
	a.cfg.Store(newCfg)
	// Revoke controls whose device was removed, disabled, lost its current
	// token hash, or changed policy limits; keep unchanged devices online.
	kept, revoked := a.devices.ReconcileConfig(newCfg)
	// Listener budget follows Σ device.maxRules.
	a.listeners.SetCapacity(newCfg.SumMaxRules())
	a.log.Info("reload_ok", "event", "reload_ok",
		"devices", len(newCfg.Devices), "keptDevices", kept, "revokedDevices", revoked,
		"listenerCapacity", newCfg.SumMaxRules())
	return nil
}

// SetPolicyEngine installs the managed policy runtime engine and immediately
// enforces entry authorization against existing rules. Passing nil disables
// the managed policy checks (legacy mode).
func (a *App) SetPolicyEngine(e *policy.Engine) {
	a.engine.Store(e)
	if e != nil {
		a.enforcePolicy(e)
	}
}

// PolicyEngine returns the active managed policy engine (may be nil).
func (a *App) PolicyEngine() *policy.Engine { return a.engine.Load() }

// AllowConnection implements session.AdmissionHook using the active managed
// policy engine. Without an engine all connections are allowed.
func (a *App) AllowConnection(deviceID, ruleID string, port int, peer netip.Addr) (bool, string) {
	e := a.engine.Load()
	if e == nil {
		return true, ""
	}
	return e.CheckAdmission(deviceID, ruleID, port, peer, a.now())
}

// Shutdown performs the graceful shutdown sequence: stop accepting new access
// and business connections, cancel queued/pending/binding sessions, keep
// control heartbeats/PONG alive while active paired sessions drain up to
// DrainTimeout, then force-close remaining sessions and control connections.
func (a *App) Shutdown() {
	a.shutdownOnce.Do(a.shutdown)
}

func (a *App) shutdown() {
	// Serialise against an in-flight reload.
	a.shuttingDown.Store(true)
	a.reloadMu.Lock()
	a.reloadMu.Unlock()

	// 0. Stop accepting new business HTTP/TCP-proxy requests and release pooled
	// idle tunnel sessions held by HTTP keep-alive connections.
	a.stopBusiness()
	a.closeDomainProxyIdleConnections()
	// 1. Stop accepting new TLS connections (controls and data BIND stay alive).
	a.devices.StopAccepting()
	// 2. Close all business listeners and cancel queued / pending / binding
	// sessions; active paired sessions keep relaying.
	a.listeners.CloseAll()
	a.sessions.CancelQueuedAndPending("SHUTTING_DOWN")
	a.log.Info("shutdown_started", "event", "shutdown_started",
		"activeSessions", a.sessions.ActiveCount(), "drainTimeoutMs", a.opts.DrainTimeout.Milliseconds())

	// 3. Wait for active sessions to drain naturally.
	deadline := time.Now().Add(a.opts.DrainTimeout)
	for a.sessions.ActiveCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(a.opts.DrainPoll)
	}
	remaining := a.sessions.ActiveCount()
	// 4. Force close remaining sessions, then shut down controls and wait.
	a.sessions.CancelAll("SHUTTING_DOWN")
	a.sessions.Stop()
	a.devices.Close()
	a.log.Info("shutdown_complete", "event", "shutdown_complete",
		"forcedSessions", remaining)
}

// ---- test/diagnostic accessors ----

// ListenersSnapshot returns the current business listener snapshot.
func (a *App) ListenersSnapshot() []listener.Info {
	return a.listeners.Snapshot()
}

// ControlByDevice returns the online control generation for a device.
func (a *App) ControlByDevice(deviceID string) *device.Control {
	return a.devices.ControlByDevice(deviceID)
}

// SessionStats returns session stats for a control generation.
func (a *App) SessionStats(controlID string) session.StatsSnapshot {
	return a.sessions.StatsFor(controlID)
}

// ActiveSessions returns the number of active paired sessions.
func (a *App) ActiveSessions() int {
	return a.sessions.ActiveCount()
}

// ForceListenerFailure makes the current listener on port fail (test hook).
func (a *App) ForceListenerFailure(port int) bool {
	for _, info := range a.listeners.Snapshot() {
		if info.Route.Port == port {
			return a.listeners.ForceFailure(info.Route.Instance)
		}
	}
	return false
}

// DeviceHandshakeSlotsInUse exposes the handshake slot count for tests.
func (a *App) DeviceHandshakeSlotsInUse() int {
	return a.devices.HandshakeSlotsInUse()
}
