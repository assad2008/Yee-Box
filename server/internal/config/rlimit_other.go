//go:build !unix

package config

// checkDescriptorBudget is a no-op on platforms without RLIMIT_NOFILE
// (Windows). The budget formula itself is still available via Config.Budget.
func checkDescriptorBudget(cfg *Config) error {
	return nil
}
