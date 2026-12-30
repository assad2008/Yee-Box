//go:build windows

package main

import (
	"os"
	"os/signal"
)

type signalEvent int

const (
	signalReload signalEvent = iota
	signalShutdown
)

// watchSignals maps os.Interrupt to shutdown. SIGHUP is not available on
// Windows; reload is a no-op stub (no reload events are emitted).
func watchSignals() (<-chan signalEvent, func()) {
	sigCh := make(chan os.Signal, 4)
	evCh := make(chan signalEvent, 4)
	signal.Notify(sigCh, os.Interrupt)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case <-sigCh:
				select {
				case evCh <- signalShutdown:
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
