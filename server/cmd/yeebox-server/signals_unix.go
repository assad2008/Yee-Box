//go:build unix

package main

import (
	"os"
	"os/signal"
	"syscall"
)

type signalEvent int

const (
	signalReload signalEvent = iota
	signalShutdown
)

// watchSignals maps SIGHUP to a reload event and SIGINT/SIGTERM to shutdown.
func watchSignals() (<-chan signalEvent, func()) {
	sigCh := make(chan os.Signal, 4)
	evCh := make(chan signalEvent, 4)
	signal.Notify(sigCh, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case s := <-sigCh:
				ev := signalShutdown
				if s == syscall.SIGHUP {
					ev = signalReload
				}
				select {
				case evCh <- ev:
				default:
				}
			}
		}
	}()
	stop := func() {
		signal.Stop(sigCh)
		close(done)
	}
	return evCh, stop
}
