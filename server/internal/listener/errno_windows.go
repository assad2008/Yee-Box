//go:build windows

package listener

import (
	"errors"
	"syscall"
)

func isAddrInUse(err error) bool {
	// Go's net package surfaces the Winsock error 10048 directly.
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.Errno(10048))
}

func platformTemporaryAcceptError(err error) bool {
	// WSAEMFILE, WSAENOBUFS, WSAEWOULDBLOCK, WSAECONNABORTED, WSAEINTR.
	for _, no := range []syscall.Errno{10024, 10055, 10035, 10053, 10004} {
		if errors.Is(err, no) {
			return true
		}
	}
	return false
}
