//go:build unix

package config

import (
	"fmt"
	"syscall"
)

// SoftNofileLimit returns the process soft RLIMIT_NOFILE.
func SoftNofileLimit() (uint64, error) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0, err
	}
	return rl.Cur, nil
}

func checkDescriptorBudget(cfg *Config) error {
	cur, err := SoftNofileLimit()
	if err != nil {
		return fmt.Errorf("read RLIMIT_NOFILE: %w", err)
	}
	// Treat very large values as unlimited.
	if cur >= 1<<60 {
		return nil
	}
	return checkBudget(cfg, cur)
}
