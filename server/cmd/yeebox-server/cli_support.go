package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"yeebox/server/internal/admin"
	"yeebox/server/internal/app"
	"yeebox/server/internal/config"
	"yeebox/server/internal/policy"
)

type runtimeSetup struct {
	hostCfg  *config.Config
	effCfg   *config.Config
	store    *policy.Store
	adminCfg *admin.Config
}

func resolvePolicyPath(hostCfg *config.Config, hostConfigPath string) string {
	p := hostCfg.PolicyFile
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(filepath.Dir(hostConfigPath), p)
	}
	return filepath.Clean(p)
}

func deriveStateDirFromPolicy(policyPath string) (string, error) {
	if filepath.Base(policyPath) != "yeebox.db" || filepath.Base(filepath.Dir(policyPath)) != "data" {
		return "", fmt.Errorf("managed policyFile must use the fixed location <stateDir>/data/yeebox.db (got %s)", policyPath)
	}
	return filepath.Dir(filepath.Dir(policyPath)), nil
}

func loadRuntimeSetup(configPath, adminConfigPath string) (*runtimeSetup, error) {
	hostCfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	var adminCfg *admin.Config
	if strings.TrimSpace(adminConfigPath) != "" {
		adminCfg, err = admin.LoadConfig(adminConfigPath)
		if err != nil {
			return nil, err
		}
	}
	if hostCfg.PolicyFile != "" {
		policyPath := resolvePolicyPath(hostCfg, configPath)
		stateDir, err := deriveStateDirFromPolicy(policyPath)
		if err != nil {
			return nil, err
		}
		if adminCfg != nil {
			want := filepath.Join(adminCfg.StateDir, "data", "yeebox.db")
			if filepath.Clean(policyPath) != filepath.Clean(want) {
				return nil, fmt.Errorf("policyFile %s must match admin stateDir policy file %s", policyPath, want)
			}
			if err := adminCfg.ValidateAgainstHost(hostCfg); err != nil {
				return nil, err
			}
		}
		store, err := policy.Open(stateDir, hostCfg)
		if err != nil {
			if err == policy.ErrUninitialized {
				return nil, fmt.Errorf("%w (expected %s); run: yeebox-server db-init -config %s -admin-config ADMIN_CONFIG", err, policyPath, configPath)
			}
			return nil, err
		}
		eff, err := store.Effective(time.Now())
		if err != nil {
			return nil, fmt.Errorf("effective policy: %w", err)
		}
		if adminCfg != nil {
			if err := adminCfg.ValidateAgainstHost(eff); err != nil {
				return nil, err
			}
		}
		return &runtimeSetup{hostCfg: hostCfg, effCfg: eff, store: store, adminCfg: adminCfg}, nil
	}
	// Legacy inline devices configuration.
	if adminCfg != nil {
		if adminCfg.Mode == admin.ModeManage {
			return nil, fmt.Errorf("admin manage mode requires a managed policyFile; use config.managed.example.json and db-init (readOnly mode is allowed for legacy viewing)")
		}
		if err := adminCfg.ValidateAgainstHost(hostCfg); err != nil {
			return nil, err
		}
		store, err := policy.NewMemory(hostCfg)
		if err != nil {
			return nil, err
		}
		return &runtimeSetup{hostCfg: hostCfg, effCfg: hostCfg, store: store, adminCfg: adminCfg}, nil
	}
	return &runtimeSetup{hostCfg: hostCfg, effCfg: hostCfg}, nil
}

// reloadAccessCertificate reloads the host config (and, in managed mode, the
// managed policy overlay) and applies it to the running relay. It never writes
// files; failures keep the old config and certificate active.
func reloadAccessCertificate(configPath string, store *policy.Store, application *app.App) error {
	newHost, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if store == nil || store.Ephemeral() {
		return application.ApplyConfig(newHost)
	}
	if newHost.PolicyFile == "" {
		return fmt.Errorf("policyFile was removed from host config; restart required")
	}
	policyPath := resolvePolicyPath(newHost, configPath)
	stateDir, err := deriveStateDirFromPolicy(policyPath)
	if err != nil {
		return err
	}
	if filepath.Clean(stateDir) != filepath.Clean(store.Dir()) {
		return fmt.Errorf("policyFile stateDir changed from %s to %s: restart required", store.Dir(), stateDir)
	}
	now := time.Now()
	eff, err := store.CompileWithHost(newHost, now)
	if err != nil {
		return err
	}
	if err := application.ApplyConfig(eff); err != nil {
		return err
	}
	store.SetHost(newHost)
	application.SetPolicyEngine(store.Engine())
	return nil
}

func readPasswordFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(raw), "\r\n"), nil
}

// expiredDeviceSig summarises which enabled devices are past their expiresAt
// so the relay can revoke them even when the management console is disabled.
func expiredDeviceSig(p *policy.Policy, now time.Time) string {
	if p == nil {
		return ""
	}
	var parts []string
	for i := range p.Devices {
		d := &p.Devices[i]
		if !d.Enabled || d.ExpiresAt == "" {
			continue
		}
		if t, err := policy.ParseTime(d.ExpiresAt); err == nil && !t.IsZero() && !now.Before(t) {
			parts = append(parts, d.ID)
		}
	}
	return strings.Join(parts, ",")
}

// runExpiryLoop enforces device authorization expiry on the data plane when
// no management console owns the periodic scheduler. Logs are emitted by the
// caller-provided logger.
func runExpiryLoop(setup *runtimeSetup, application *app.App, logger func(string, ...any), stop <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	lastSig := expiredDeviceSig(setup.store.Current(), time.Now())
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		now := time.Now()
		application.MaintenanceTick(setup.store, now)
		sig := expiredDeviceSig(setup.store.Current(), now)
		if sig == lastSig {
			continue
		}
		eff, err := setup.store.Effective(now)
		if err != nil {
			if logger != nil {
				logger("authorization_expiry_compile_failed", "event", "authorization_expiry_compile_failed", "error", err.Error())
			}
			continue
		}
		if err := application.ApplyConfig(eff); err != nil {
			if logger != nil {
				logger("authorization_expiry_apply_failed", "event", "authorization_expiry_apply_failed", "error", err.Error())
			}
			continue
		}
		application.SetPolicyEngine(setup.store.Engine())
		lastSig = sig
		if logger != nil {
			logger("authorization_expired_applied", "event", "authorization_expired_applied", "expiredDevices", sig)
		}
	}
}
