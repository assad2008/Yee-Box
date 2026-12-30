// Package listener manages dynamic TCP4 business listeners with a bounded
// listener budget, per-listener accept loops, backoff on transient accept
// errors and failure callbacks for unexpected listener exits.
package listener

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// CodePortInUse is returned when the kernel reports the port is taken.
	CodePortInUse = "PORT_IN_USE"
	// CodeListenerFailed covers all other bind/accept failures and budget
	// exhaustion.
	CodeListenerFailed = "LISTENER_FAILED"

	// MinAcceptBackoff is the initial delay after a transient accept error.
	MinAcceptBackoff = 50 * time.Millisecond
	// MaxAcceptBackoff caps the transient accept error backoff.
	MaxAcceptBackoff = time.Second
)

// Error is a bind error carrying a protocol rule-result code.
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string {
	if e.Err == nil {
		return e.Code
	}
	return fmt.Sprintf("%s: %v", e.Code, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

// Route pins the rule generation and instance that a listener serves. Handles
// are opaque to this package (the session rule runtime).
type Route struct {
	ControlID string
	DeviceID  string
	RuleID    string
	Gen       uint32
	Port      int
	Instance  uint64
	Handle    any
}

// Info is a snapshot entry describing one listener.
type Info struct {
	Route     Route
	BindAddr  string
	Started   bool
	StartedAt time.Time
}

type portKey struct {
	addr netip.Addr
	port int
}

type listenerState int32

const (
	stateBound listenerState = iota
	stateStarted
	stateClosed
	stateFailed
)

// Manager owns the port table for business listeners.
type Manager struct {
	mu           sync.Mutex
	entries      map[portKey]*Listener
	nextInstance uint64
	capacity     int
	used         int
	closed       bool
	onAccept     func(Route, *net.TCPConn, netip.AddrPort)
	onFailure    func(Route, string)
	log          *slog.Logger
	now          func() time.Time
	backoffMin   time.Duration
	backoffMax   time.Duration
}

// NewManager creates a listener manager. capacity is the maximum number of
// simultaneously bound listeners (including bound-but-not-started ones).
func NewManager(capacity int, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Manager{
		entries:    make(map[portKey]*Listener),
		capacity:   capacity,
		log:        log,
		now:        time.Now,
		backoffMin: MinAcceptBackoff,
		backoffMax: MaxAcceptBackoff,
	}
}

// SetOnAccept installs the accept callback (invoked synchronously from the
// listener accept loop with ownership of conn).
func (m *Manager) SetOnAccept(fn func(Route, *net.TCPConn, netip.AddrPort)) {
	m.mu.Lock()
	m.onAccept = fn
	m.mu.Unlock()
}

// SetOnFailure installs the failure callback invoked once when a started
// listener exits unexpectedly (not after Close).
func (m *Manager) SetOnFailure(fn func(Route, string)) {
	m.mu.Lock()
	m.onFailure = fn
	m.mu.Unlock()
}

// SetCapacity updates the listener slot budget.
func (m *Manager) SetCapacity(n int) {
	m.mu.Lock()
	m.capacity = n
	m.mu.Unlock()
}

// Capacity returns the current listener slot budget.
func (m *Manager) Capacity() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.capacity
}

// Used returns the number of reserved listener slots.
func (m *Manager) Used() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.used
}

// Bind reserves a listener slot and binds a TCP4 listener at addr:port without
// starting its accept loop. Call Start to begin accepting. On error the slot
// is released.
func (m *Manager) Bind(addr netip.Addr, port int, route Route) (*Listener, error) {
	if !addr.Is4() || addr.Is4In6() {
		return nil, &Error{Code: CodeListenerFailed, Err: fmt.Errorf("bind address %v is not IPv4", addr)}
	}
	if port < 1024 || port > 65535 {
		return nil, &Error{Code: CodeListenerFailed, Err: fmt.Errorf("port %d out of range", port)}
	}
	key := portKey{addr: addr, port: port}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, &Error{Code: CodeListenerFailed, Err: errors.New("listener manager closed")}
	}
	if _, exists := m.entries[key]; exists {
		return nil, &Error{Code: CodePortInUse, Err: fmt.Errorf("%s:%d already has a listener", addr, port)}
	}
	// Reserve the slot before bind.
	if m.used >= m.capacity {
		return nil, &Error{Code: CodeListenerFailed, Err: fmt.Errorf("listener budget exhausted (%d slots)", m.capacity)}
	}
	m.used++
	ln, err := net.Listen("tcp4", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
	if err != nil {
		m.used--
		code := CodeListenerFailed
		if isAddrInUse(err) {
			code = CodePortInUse
		}
		return nil, &Error{Code: code, Err: err}
	}
	tcpLn, ok := ln.(*net.TCPListener)
	if !ok {
		ln.Close()
		m.used--
		return nil, &Error{Code: CodeListenerFailed, Err: errors.New("listener is not TCP")}
	}
	m.nextInstance++
	route.Instance = m.nextInstance
	route.Port = port
	l := &Listener{
		mgr:      m,
		key:      key,
		addr:     addr,
		route:    route,
		ln:       tcpLn,
		closedCh: make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	l.state.Store(int32(stateBound))
	m.entries[key] = l
	return l, nil
}

// Close closes all listeners and prevents new binds.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	m.closed = true
	list := make([]*Listener, 0, len(m.entries))
	for _, l := range m.entries {
		list = append(list, l)
	}
	m.mu.Unlock()
	for _, l := range list {
		_ = l.Close()
	}
}

// Snapshot returns the current listeners ordered by port and bind address.
func (m *Manager) Snapshot() []Info {
	m.mu.Lock()
	out := make([]Info, 0, len(m.entries))
	for _, l := range m.entries {
		started := l.state.Load() == int32(stateStarted)
		var startedAt time.Time
		if ns := l.startedAtNano.Load(); ns != 0 {
			startedAt = time.Unix(0, ns)
		}
		out = append(out, Info{Route: l.route, BindAddr: l.addr.String(), Started: started, StartedAt: startedAt})
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Route.Port != out[j].Route.Port {
			return out[i].Route.Port < out[j].Route.Port
		}
		return out[i].BindAddr < out[j].BindAddr
	})
	return out
}

// Listener is one bound TCP4 listener.
type Listener struct {
	mgr           *Manager
	key           portKey
	addr          netip.Addr
	route         Route
	ln            *net.TCPListener
	state         atomic.Int32
	started       atomic.Bool
	startedAtNano atomic.Int64
	closedCh      chan struct{}
	closeChOnce   sync.Once
	doneCh        chan struct{}
	doneOnce      sync.Once
	startOnce     sync.Once
}

// Route returns the pinned route metadata (including instance and port).
func (l *Listener) Route() Route { return l.route }

// Instance returns the unique listener instance identifier.
func (l *Listener) Instance() uint64 { return l.route.Instance }

// Started reports whether the accept loop is running.
func (l *Listener) Started() bool { return l.state.Load() == int32(stateStarted) }

// StartedAt returns when the accept loop started (zero before Start).
func (l *Listener) StartedAt() time.Time {
	if ns := l.startedAtNano.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

// Addr returns the listener's bound address.
func (l *Listener) Addr() net.Addr { return l.ln.Addr() }

func (l *Listener) closeChannels() {
	l.closeChOnce.Do(func() { close(l.closedCh) })
}

func (l *Listener) signalDone() {
	l.doneOnce.Do(func() { close(l.doneCh) })
}

// Start begins the accept loop. It is safe to call once; subsequent calls are
// ignored.
func (l *Listener) Start() {
	l.startOnce.Do(func() {
		if !l.state.CompareAndSwap(int32(stateBound), int32(stateStarted)) {
			// Closed before start: ensure done is signalled for Close waiters.
			return
		}
		l.started.Store(true)
		l.startedAtNano.Store(l.mgr.now().UnixNano())
		go l.acceptLoop()
	})
}

func (l *Listener) configureConn(c *net.TCPConn) {
	_ = c.SetNoDelay(true)
	_ = c.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable:   true,
		Idle:     60 * time.Second,
		Interval: 15 * time.Second,
		Count:    3,
	})
}

func tcpAddrPort(addr net.Addr) netip.AddrPort {
	if ta, ok := addr.(*net.TCPAddr); ok {
		ap := ta.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	ap, _ := netip.ParseAddrPort(addr.String())
	return ap
}

func isTemporaryAcceptError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EINTR) {
		return true
	}
	if platformTemporaryAcceptError(err) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (l *Listener) acceptLoop() {
	defer l.signalDone()
	backoff := l.mgr.backoffMin
	if backoff <= 0 {
		backoff = MinAcceptBackoff
	}
	maxBackoff := l.mgr.backoffMax
	if maxBackoff < backoff {
		maxBackoff = backoff
	}
	var lastLog time.Time
	for {
		c, err := l.ln.AcceptTCP()
		if err != nil {
			if l.state.Load() != int32(stateStarted) {
				return
			}
			if isTemporaryAcceptError(err) {
				now := l.mgr.now()
				if now.Sub(lastLog) >= 5*time.Second {
					l.mgr.log.Warn("listener_accept_backoff",
						"event", "listener_accept_backoff",
						"deviceId", l.route.DeviceID, "ruleId", l.route.RuleID,
						"code", "ACCEPT_ERROR", "error", err.Error(), "backoffMs", backoff.Milliseconds())
					lastLog = now
				}
				timer := time.NewTimer(backoff)
				select {
				case <-timer.C:
				case <-l.closedCh:
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					return
				}
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
				continue
			}
			l.fail(err)
			return
		}
		backoff = l.mgr.backoffMin
		if backoff <= 0 {
			backoff = MinAcceptBackoff
		}
		if l.state.Load() != int32(stateStarted) {
			_ = c.Close()
			return
		}
		l.configureConn(c)
		remote := tcpAddrPort(c.RemoteAddr())
		l.mgr.mu.Lock()
		cb := l.mgr.onAccept
		l.mgr.mu.Unlock()
		if cb != nil {
			cb(l.route, c, remote)
		} else {
			_ = c.Close()
		}
	}
}

// fail handles an unexpected permanent accept error: removes the listener from
// the port table, releases its slot, logs, and invokes the failure callback.
func (l *Listener) fail(err error) {
	if !l.state.CompareAndSwap(int32(stateStarted), int32(stateFailed)) {
		return
	}
	m := l.mgr
	m.mu.Lock()
	if cur := m.entries[l.key]; cur == l {
		delete(m.entries, l.key)
		m.used--
	}
	cb := m.onFailure
	m.mu.Unlock()
	l.closeChannels()
	_ = l.ln.Close()
	m.log.Warn("listener_failed",
		"event", "listener_failed",
		"deviceId", l.route.DeviceID, "ruleId", l.route.RuleID,
		"controlId", l.route.ControlID, "gen", l.route.Gen,
		"port", l.route.Port, "instance", l.route.Instance,
		"code", CodeListenerFailed, "error", err.Error())
	if cb != nil {
		cb(l.route, CodeListenerFailed)
	}
}

// Close stops the listener. It never triggers the failure callback and is
// idempotent. Closing a running listener waits for its accept loop to exit.
func (l *Listener) Close() error {
	for {
		st := listenerState(l.state.Load())
		switch st {
		case stateClosed:
			return nil
		case stateFailed:
			return nil
		default:
			if !l.state.CompareAndSwap(int32(st), int32(stateClosed)) {
				continue
			}
			m := l.mgr
			m.mu.Lock()
			if cur := m.entries[l.key]; cur == l {
				delete(m.entries, l.key)
				m.used--
			}
			m.mu.Unlock()
			l.closeChannels()
			err := l.ln.Close()
			if l.started.Load() {
				<-l.doneCh
			} else {
				l.signalDone()
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
	}
}

// ForceFailure closes the underlying socket without marking the listener as
// user-closed so the accept loop treats it as an unexpected failure. It is
// used by tests and diagnostics; the failure callback fires asynchronously.
func (l *Listener) ForceFailure() bool {
	if l.state.Load() != int32(stateStarted) {
		return false
	}
	_ = l.ln.Close()
	return true
}

// ForceFailure makes the started listener with the given instance id fail.
func (m *Manager) ForceFailure(instance uint64) bool {
	m.mu.Lock()
	var target *Listener
	for _, l := range m.entries {
		if l.route.Instance == instance {
			target = l
			break
		}
	}
	m.mu.Unlock()
	if target == nil {
		return false
	}
	return target.ForceFailure()
}
