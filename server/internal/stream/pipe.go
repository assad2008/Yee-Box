// Package stream provides an in-process full-duplex net.Conn pair with
// backpressure, deadlines and TCP-like half close semantics. Go uses it to
// hand a tunnel stream from the session relay to the business HTTP/TCP layer.
package stream

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const defaultBufferLimit = 64 << 10

// Pipe is one endpoint of an in-process stream pair.
type Pipe struct {
	shared *shared
	self   *endpoint
	peer   *endpoint
}

type shared struct {
	mu   sync.Mutex
	cond *sync.Cond
}

type endpoint struct {
	rbuf          []byte
	readDeadline  time.Time
	writeDeadline time.Time
	writeClosed   bool // local side called CloseWrite
	closed        bool // Close called on either endpoint
}

// NewPipe returns two connected endpoints. Bytes written to one endpoint can
// be read from the other. CloseWrite half-closes one direction while reads of
// already buffered data continue.
func NewPipe() (*Pipe, *Pipe) {
	s := &shared{}
	s.cond = sync.NewCond(&s.mu)
	a := &endpoint{}
	b := &endpoint{}
	p1 := &Pipe{shared: s, self: a, peer: b}
	p2 := &Pipe{shared: s, self: b, peer: a}
	return p1, p2
}

func (p *Pipe) signal() { p.shared.cond.Broadcast() }

// waitLocked waits on the shared condition until ready returns true, the
// deadline expires, or the endpoint is closed. Caller holds shared.mu.
func (p *Pipe) waitLocked(deadline time.Time, ready func() bool) error {
	if ready() {
		return nil
	}
	if p.self.closed || p.peer.closed {
		return io.ErrClosedPipe
	}
	if deadline.IsZero() {
		for !ready() && !p.self.closed && !p.peer.closed {
			p.shared.cond.Wait()
		}
		if ready() {
			return nil
		}
		return io.ErrClosedPipe
	}
	if !time.Now().Before(deadline) {
		return os.ErrDeadlineExceeded
	}
	timer := time.AfterFunc(time.Until(deadline), func() {
		p.shared.mu.Lock()
		p.shared.cond.Broadcast()
		p.shared.mu.Unlock()
	})
	defer timer.Stop()
	for !ready() && !p.self.closed && !p.peer.closed {
		if !time.Now().Before(deadline) {
			return os.ErrDeadlineExceeded
		}
		p.shared.cond.Wait()
	}
	if ready() {
		return nil
	}
	return io.ErrClosedPipe
}

func (p *Pipe) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	p.shared.mu.Lock()
	defer p.shared.mu.Unlock()
	ready := func() bool {
		return len(p.self.rbuf) > 0 || p.peer.writeClosed || p.self.closed || p.peer.closed
	}
	if err := p.waitLocked(p.self.readDeadline, ready); err != nil {
		if errors.Is(err, io.ErrClosedPipe) && len(p.self.rbuf) > 0 {
			// Buffered data remains readable after peer half-close.
		} else {
			return 0, err
		}
	}
	if len(p.self.rbuf) > 0 {
		n := copy(b, p.self.rbuf)
		p.self.rbuf = p.self.rbuf[n:]
		if len(p.self.rbuf) == 0 {
			p.self.rbuf = nil
		}
		p.shared.cond.Broadcast()
		return n, nil
	}
	if p.peer.writeClosed || p.self.closed || p.peer.closed {
		return 0, io.EOF
	}
	return 0, io.EOF
}

func (p *Pipe) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	written := 0
	for len(b) > 0 {
		p.shared.mu.Lock()
		ready := func() bool {
			return p.self.closed || p.peer.closed || p.self.writeClosed ||
				len(p.peer.rbuf) < defaultBufferLimit
		}
		deadline := p.self.writeDeadline
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			p.shared.mu.Unlock()
			if written > 0 {
				return written, nil
			}
			return 0, os.ErrDeadlineExceeded
		}
		err := p.waitLocked(deadline, ready)
		if err != nil {
			p.shared.mu.Unlock()
			if written > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
				return written, nil
			}
			return written, err
		}
		if p.self.closed || p.peer.closed || p.self.writeClosed {
			p.shared.mu.Unlock()
			if written > 0 {
				return written, nil
			}
			return 0, io.ErrClosedPipe
		}
		space := defaultBufferLimit - len(p.peer.rbuf)
		if space > len(b) {
			space = len(b)
		}
		if space <= 0 {
			p.shared.mu.Unlock()
			continue
		}
		p.peer.rbuf = append(p.peer.rbuf, b[:space]...)
		written += space
		b = b[space:]
		p.shared.cond.Broadcast()
		p.shared.mu.Unlock()
	}
	return written, nil
}

// CloseWrite closes the write side of this endpoint; the peer observes EOF
// after draining buffered bytes.
func (p *Pipe) CloseWrite() error {
	p.shared.mu.Lock()
	p.self.writeClosed = true
	p.shared.cond.Broadcast()
	p.shared.mu.Unlock()
	return nil
}

// CloseGraceful signals EOF on both write directions without discarding
// already-buffered unread bytes, allowing readers to drain the response tail
// before observing io.EOF. Any subsequent writes return io.ErrClosedPipe.
func (p *Pipe) CloseGraceful() error {
	p.shared.mu.Lock()
	p.self.writeClosed = true
	p.peer.writeClosed = true
	p.shared.cond.Broadcast()
	p.shared.mu.Unlock()
	return nil
}

// Close closes the stream (both directions) and wakes all blocked I/O.
func (p *Pipe) Close() error {
	p.shared.mu.Lock()
	p.self.closed = true
	p.peer.closed = true
	p.self.rbuf = nil
	p.peer.rbuf = nil
	p.shared.cond.Broadcast()
	p.shared.mu.Unlock()
	return nil
}

func (p *Pipe) LocalAddr() net.Addr  { return pipeAddr("pipe-local") }
func (p *Pipe) RemoteAddr() net.Addr { return pipeAddr("pipe-peer") }

func (p *Pipe) SetDeadline(t time.Time) error {
	p.shared.mu.Lock()
	p.self.readDeadline = t
	p.self.writeDeadline = t
	p.shared.cond.Broadcast()
	p.shared.mu.Unlock()
	return nil
}

func (p *Pipe) SetReadDeadline(t time.Time) error {
	p.shared.mu.Lock()
	p.self.readDeadline = t
	p.shared.cond.Broadcast()
	p.shared.mu.Unlock()
	return nil
}

func (p *Pipe) SetWriteDeadline(t time.Time) error {
	p.shared.mu.Lock()
	p.self.writeDeadline = t
	p.shared.cond.Broadcast()
	p.shared.mu.Unlock()
	return nil
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }
