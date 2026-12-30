package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"yeebox/server/internal/protocol"
)

const (
	// DefaultWriteTimeout is the per-write blocking limit (15 seconds).
	DefaultWriteTimeout = 15 * time.Second
	// DefaultDrainTimeout is how long the session may take to finish after
	// both FINs have been handled (5 seconds).
	DefaultDrainTimeout = 5 * time.Second
	// DefaultIdleTimeout is used when a rule's idle timeout is unavailable.
	DefaultIdleTimeout = 300 * time.Second
	// MaxChunk is the maximum payload per DATA frame.
	MaxChunk = protocol.MaxData
	// RstWriteTimeout bounds the best-effort RST attempt on failure.
	RstWriteTimeout = 500 * time.Millisecond

	CodeIdleTimeout   = "IDLE_TIMEOUT"
	CodeWriteTimeout  = "WRITE_TIMEOUT"
	CodeIOError       = "IO_ERROR"
	CodeProtocolError = "PROTOCOL_ERROR"
	CodeCanceled      = "CANCELED"
)

// Result describes how a relay run ended.
type Result struct {
	// Normal is true when both directions completed with FIN and clean EOF.
	Normal bool
	// Canceled is true when the run was stopped by external context cancel.
	Canceled bool
	// Remote is true when the failure was initiated by the device (RST).
	Remote bool
	// Code is the failure code (empty for Normal).
	Code string
}

// Stream is the access-side connection used by the relay. It supports
// half-close (both *net.TCPConn and in-process pipe endpoints implement it).
type Stream interface {
	net.Conn
	CloseWrite() error
}

// Config configures one relay run.
type Config struct {
	IdleTimeout  time.Duration
	WriteTimeout time.Duration
	DrainTimeout time.Duration
	// DeviceBucket and RuleBucket are the shared bandwidth buckets (nil means
	// unlimited at that layer).
	DeviceBucket *Bucket
	RuleBucket   *Bucket
	// BytesUp counts device->client payload bytes (ESP to Go direction);
	// BytesDown counts client->device payload bytes.
	BytesUp   *atomic.Int64
	BytesDown *atomic.Int64
	// Now may be overridden in tests.
	Now func() time.Time
}

type finishOpts struct {
	normal   bool
	canceled bool
	remote   bool
	skipRST  bool
}

type relay struct {
	cfg    Config
	now    func() time.Time
	ctx    context.Context
	cancel context.CancelFunc
	pub    Stream
	data   *tls.Conn

	writeMu         sync.Mutex // serialises all data TLS writes
	dataWriteBroken bool       // guarded by writeMu

	mu           sync.Mutex
	result       Result
	finished     bool
	pubFin       bool
	devFin       bool
	lastActivity time.Time

	done     chan struct{}
	wakeIdle chan struct{}
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Run relays bytes between the public TCP connection and the paired data TLS
// connection until normal completion, failure, or context cancellation. It
// always closes both connections before returning.
func Run(ctx context.Context, pub Stream, data *tls.Conn, cfg Config) Result {
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = DefaultDrainTimeout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	ctx2, cancel := context.WithCancel(ctx)
	r := &relay{
		cfg:      cfg,
		now:      cfg.Now,
		ctx:      ctx2,
		cancel:   cancel,
		pub:      pub,
		data:     data,
		done:     make(chan struct{}),
		wakeIdle: make(chan struct{}, 1),
	}
	r.lastActivity = r.now()

	if ctx.Err() != nil {
		r.finish(CodeCanceled, finishOpts{canceled: true, skipRST: true})
		cancel()
		return r.snapshot()
	}

	// Stop the relay when the caller cancels its context (session finalised
	// externally).
	go func() {
		select {
		case <-r.done:
		case <-ctx.Done():
			r.finish(CodeCanceled, finishOpts{canceled: true, skipRST: true})
		}
	}()
	go r.idleLoop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		r.uplink()
	}()
	go func() {
		defer wg.Done()
		r.downlink()
	}()
	wg.Wait()
	// Defensive: both pumps only return after finish, except on cancellation
	// racing with normal completion.
	r.finish(CodeIOError, finishOpts{skipRST: true})
	cancel()
	return r.snapshot()
}

func (r *relay) snapshot() Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.result
}

func (r *relay) isFinished() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.finished
}

// finish records the terminal outcome once, optionally writes a best-effort
// RST frame, and closes both connections to unblock I/O.
func (r *relay) finish(code string, o finishOpts) {
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		return
	}
	r.finished = true
	res := Result{Normal: o.normal, Canceled: o.canceled, Remote: o.remote}
	if !o.normal {
		res.Code = code
	}
	r.result = res
	r.mu.Unlock()

	close(r.done)
	r.cancel()

	if !o.skipRST && !o.normal && !o.canceled && !o.remote && code != "" {
		// Best-effort RST; never block behind a long in-flight write.
		if r.writeMu.TryLock() {
			if !r.dataWriteBroken {
				r.data.SetWriteDeadline(time.Now().Add(RstWriteTimeout))
				_ = protocol.WriteFrame(r.data, &protocol.Rst{Code: code})
				r.dataWriteBroken = true
			}
			r.writeMu.Unlock()
		}
	}
	if o.normal {
		if gc, ok := r.pub.(interface{ CloseGraceful() error }); ok {
			_ = gc.CloseGraceful()
		} else {
			_ = r.pub.Close()
		}
	} else {
		_ = r.pub.Close()
	}
	// Never let TLS close_notify block on a dead or timed-out peer.
	r.data.SetDeadline(time.Now())
	r.data.Close()
}

func (r *relay) touchActivity() {
	now := r.now()
	r.mu.Lock()
	r.lastActivity = now
	r.mu.Unlock()
	select {
	case r.wakeIdle <- struct{}{}:
	default:
	}
}

func (r *relay) idleLoop() {
	for {
		r.mu.Lock()
		last := r.lastActivity
		r.mu.Unlock()
		wait := r.cfg.IdleTimeout - r.now().Sub(last)
		if wait <= 0 {
			r.finish(CodeIdleTimeout, finishOpts{})
			return
		}
		timer := time.NewTimer(wait)
		select {
		case <-r.done:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-r.wakeIdle:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
}

func (r *relay) setDrainDeadline() {
	r.data.SetReadDeadline(time.Now().Add(r.cfg.DrainTimeout))
}

func (r *relay) uplink() {
	buf := make([]byte, MaxChunk)
	for {
		n, err := r.pub.Read(buf)
		if n > 0 {
			r.touchActivity()
			// Rate-limit wait happens before starting the write timeout.
			if werr := WaitBoth(r.ctx, r.cfg.DeviceBucket, r.cfg.RuleBucket, n); werr != nil {
				return
			}
			if !r.writeDataPayload(buf[:n]) {
				return
			}
			if r.cfg.BytesDown != nil {
				r.cfg.BytesDown.Add(int64(n))
			}
			r.touchActivity()
		}
		if err != nil {
			if err == io.EOF {
				r.writeDataFin()
				return
			}
			if r.isFinished() {
				return
			}
			r.finish(CodeIOError, finishOpts{})
			return
		}
	}
}

// writeDataPayload writes one DATA frame to the data TLS connection. It returns
// false when the relay has terminated.
func (r *relay) writeDataPayload(payload []byte) bool {
	frame, err := protocol.EncodeFrame(&protocol.Data{Payload: payload})
	if err != nil {
		r.finish(CodeProtocolError, finishOpts{skipRST: true})
		return false
	}
	r.writeMu.Lock()
	if r.dataWriteBroken {
		r.writeMu.Unlock()
		return false
	}
	r.data.SetWriteDeadline(time.Now().Add(r.cfg.WriteTimeout))
	err = protocol.WriteAll(r.data, frame)
	if err != nil {
		code := CodeIOError
		if isTimeout(err) {
			code = CodeWriteTimeout
		}
		// A timed-out/broken TLS write poisons the connection: never reuse it
		// and never attempt an RST on it.
		r.dataWriteBroken = true
		r.writeMu.Unlock()
		r.finish(code, finishOpts{skipRST: true})
		return false
	}
	r.data.SetWriteDeadline(time.Time{})
	r.writeMu.Unlock()
	return true
}

func (r *relay) writeDataFin() bool {
	frame, err := protocol.EncodeFrame(&protocol.Fin{})
	if err != nil {
		r.finish(CodeProtocolError, finishOpts{skipRST: true})
		return false
	}
	r.writeMu.Lock()
	if r.dataWriteBroken {
		r.writeMu.Unlock()
		return false
	}
	r.data.SetWriteDeadline(time.Now().Add(r.cfg.WriteTimeout))
	err = protocol.WriteAll(r.data, frame)
	if err != nil {
		code := CodeIOError
		if isTimeout(err) {
			code = CodeWriteTimeout
		}
		r.dataWriteBroken = true
		r.writeMu.Unlock()
		r.finish(code, finishOpts{skipRST: true})
		return false
	}
	r.data.SetWriteDeadline(time.Time{})
	r.writeMu.Unlock()

	r.mu.Lock()
	r.pubFin = true
	both := r.devFin
	r.mu.Unlock()
	if both {
		r.setDrainDeadline()
	}
	return true
}

func (r *relay) writePublic(payload []byte) bool {
	r.pub.SetWriteDeadline(time.Now().Add(r.cfg.WriteTimeout))
	err := protocol.WriteAll(r.pub, payload)
	if err != nil {
		code := CodeIOError
		if isTimeout(err) {
			code = CodeWriteTimeout
		}
		r.finish(code, finishOpts{})
		return false
	}
	r.pub.SetWriteDeadline(time.Time{})
	return true
}

func (r *relay) downlink() {
	for {
		msg, err := protocol.ReadFrame(r.data, protocol.DataServer)
		if err != nil {
			if r.isFinished() {
				return
			}
			r.mu.Lock()
			devFin, pubFin := r.devFin, r.pubFin
			r.mu.Unlock()
			if err == io.EOF {
				switch {
				case devFin && pubFin:
					r.finish("", finishOpts{normal: true})
				case devFin:
					// Peer closed TLS before we sent FIN: premature TLS EOF.
					r.finish(CodeIOError, finishOpts{})
				default:
					// TLS close_notify without FIN is not a business FIN.
					r.finish(CodeProtocolError, finishOpts{})
				}
				return
			}
			if devFin && pubFin && isTimeout(err) {
				// Both FINs handled but the drain did not complete in time.
				r.finish(CodeIOError, finishOpts{})
				return
			}
			r.finish(CodeIOError, finishOpts{})
			return
		}
		r.mu.Lock()
		devFin := r.devFin
		r.mu.Unlock()
		if devFin {
			// Any frame after FIN (DATA, repeated FIN, RST) is a protocol error.
			r.finish(CodeProtocolError, finishOpts{})
			return
		}
		switch m := msg.(type) {
		case *protocol.Data:
			if len(m.Payload) == 0 {
				r.finish(CodeProtocolError, finishOpts{})
				return
			}
			r.touchActivity()
			if werr := WaitBoth(r.ctx, r.cfg.DeviceBucket, r.cfg.RuleBucket, len(m.Payload)); werr != nil {
				return
			}
			if !r.writePublic(m.Payload) {
				return
			}
			if r.cfg.BytesUp != nil {
				r.cfg.BytesUp.Add(int64(len(m.Payload)))
			}
			r.touchActivity()
		case *protocol.Fin:
			r.mu.Lock()
			r.devFin = true
			both := r.pubFin
			r.mu.Unlock()
			if err := r.pub.CloseWrite(); err != nil {
				r.finish(CodeIOError, finishOpts{})
				return
			}
			if both {
				r.setDrainDeadline()
			}
		case *protocol.Rst:
			r.finish(m.Code, finishOpts{remote: true})
			return
		default:
			r.finish(CodeProtocolError, finishOpts{})
			return
		}
	}
}
