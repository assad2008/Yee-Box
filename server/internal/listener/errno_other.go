//go:build !windows

package listener

import (
	"errors"
	"syscall"
)

func isAddrInUse(err error) bool { return errors.Is(err, syscall.EADDRINUSE) }

func platformTemporaryAcceptError(err error) bool { return false }
