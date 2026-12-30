// Command yeebox-server is the YeeBox TCP relay node (YB/1 protocol).
//
// Subcommands:
//
//	serve -config PATH [-admin-config PATH]   run the relay node (and optional admin console)
//	check -config PATH [-admin-config PATH]   strictly validate policy/admin files without serving
//	token new                                 generate a device token and its SHA-256 hash
//	version                                   print version information
//	admin init -admin-config PATH [...]       create the first management administrator (username + password)
//	db-init -config PATH -admin-config PATH   initialize an empty SQLite policy
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"time"
	"yeebox/server/internal/storage"

	"yeebox/server/internal/admin"
	"yeebox/server/internal/app"
	"yeebox/server/internal/auth"
	"yeebox/server/internal/config"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/telemetry"
)

// Version is the yeebox-server release version. It may be overridden at build
// time with -ldflags "-X main.Version=...".
var Version = "1.0.0"

const protocolVersion = "YB/1"

const usageText = `Usage: yeebox-server <command> [options]

Commands:
  serve -config PATH [-admin-config PATH]   Run the relay node (and optional management console).
  check -config PATH [-admin-config PATH]   Validate the policy file, admin config, certificates and keys, then exit.
  token new                                 Generate a device token and its SHA-256 token hash (shown once).
  admin init -admin-config PATH [...]       Create the first management administrator (username + password, no client certificate).
  db-init -config PATH -admin-config PATH   Initialize an empty SQLite policy.
  db-backup -state-dir PATH -out FILE       Save a new SQLite snapshot.
  version                                   Print version information.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "token":
		return runToken(args[1:], stdout, stderr)
	case "admin":
		return runAdmin(args[1:], stdout, stderr)
	case "db-init":
		return runDBInit(args[1:], stdout, stderr)
	case "db-backup":
		fs := flag.NewFlagSet("db-backup", flag.ContinueOnError)
		dir := fs.String("state-dir", "", "state directory")
		out := fs.String("out", "", "new output file")
		if fs.Parse(args[1:]) != nil || *dir == "" || *out == "" {
			return 2
		}
		if err := admin.BackupDatabase(*dir, *out); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	case "version":
		if len(args) > 1 {
			fmt.Fprintln(stderr, "yeebox-server: version takes no arguments")
			return 2
		}
		fmt.Fprintf(stdout, "yeebox-server %s (protocol %s, %s %s/%s)\n",
			Version, protocolVersion, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	default:
		fmt.Fprintf(stderr, "yeebox-server: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func parseServeFlags(name string, args []string, stderr io.Writer) (configPath, adminConfigPath string, code int) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPathPtr := fs.String("config", "", "path to the policy file")
	adminConfigPtr := fs.String("admin-config", "", "path to the optional admin console config")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: yeebox-server %s -config PATH [-admin-config PATH]\n", name)
	}
	if err := fs.Parse(args); err != nil {
		return "", "", 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "yeebox-server: %s: unexpected argument %q\n", name, fs.Arg(0))
		return "", "", 2
	}
	if strings.TrimSpace(*configPathPtr) == "" {
		fmt.Fprintf(stderr, "yeebox-server: %s: -config PATH is required\n", name)
		return "", "", 2
	}
	return *configPathPtr, strings.TrimSpace(*adminConfigPtr), 0
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	configPath, adminPath, code := parseServeFlags("check", args, stderr)
	if code != 0 {
		return code
	}
	setup, err := loadRuntimeSetup(configPath, adminPath)
	if err != nil {
		fmt.Fprintf(stderr, "yeebox-server: check failed: %v\n", err)
		return 1
	}
	line := fmt.Sprintf("config OK: listen=%s publicBind=%s devices=%d reservedPorts=%d descriptorBudget=%d",
		setup.effCfg.Listen, setup.effCfg.PublicBind, len(setup.effCfg.Devices), len(setup.effCfg.ReservedPorts), setup.effCfg.Budget())
	if setup.store != nil {
		line += fmt.Sprintf(" policyVersion=%d", setup.store.Version())
	}
	if setup.adminCfg != nil {
		line += fmt.Sprintf(" admin=%s mode=%s origin=%s", setup.adminCfg.Listen, setup.adminCfg.Mode, setup.adminCfg.Origin)
	}
	fmt.Fprintln(stdout, line)
	return 0
}

func runToken(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "new" {
		fmt.Fprintln(stderr, "Usage: yeebox-server token new")
		return 2
	}
	raw, hash, err := auth.GenerateToken()
	if err != nil {
		fmt.Fprintf(stderr, "yeebox-server: token generation failed: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "YeeBox device token (shown once; enter on the device):")
	fmt.Fprintln(stdout, raw)
	fmt.Fprintln(stdout, "tokenHash (put this SHA-256 digest in config.json tokenHashes):")
	fmt.Fprintln(stdout, hash)
	return 0
}

func runServe(args []string, stdout, stderr io.Writer) int {
	configPath, adminPath, code := parseServeFlags("serve", args, stderr)
	if code != 0 {
		return code
	}
	setup, err := loadRuntimeSetup(configPath, adminPath)
	if err != nil {
		fmt.Fprintf(stderr, "yeebox-server: config error: %v\n", err)
		return 1
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	application, err := app.New(setup.effCfg, app.Options{Logger: logger})
	if err != nil {
		fmt.Fprintf(stderr, "yeebox-server: init failed: %v\n", err)
		return 1
	}
	if setup.store != nil && setup.hostCfg.PolicyFile != "" {
		application.SetDomainStore(setup.store)
		application.SetPolicyEngine(setup.store.Engine())
	}
	if err := application.Start(); err != nil {
		logger.Error("start_failed", "event", "start_failed", "error", err.Error(), "code", "LISTEN_FAILED")
		fmt.Fprintf(stderr, "yeebox-server: start failed: %v\n", err)
		return 1
	}
	logger.Info("started", "event", "started", "version", Version, "protocol", protocolVersion,
		"listen", application.Addr().String(), "devices", len(setup.effCfg.Devices))

	var adminSrv *admin.Server
	if setup.adminCfg != nil {
		tel := telemetry.New(time.Now)
		adminSrv, err = admin.New(admin.Deps{
			Config: setup.adminCfg, App: application, Store: setup.store, Telemetry: tel,
			Version: Version, Logger: logger,
			ReloadAccessCertificate: func() error {
				return reloadAccessCertificate(configPath, setup.store, application)
			},
		})
		if err != nil {
			logger.Error("admin_init_failed", "event", "admin_init_failed", "error", err.Error())
			fmt.Fprintf(stderr, "yeebox-server: admin init failed: %v\n", err)
			application.Shutdown()
			return 1
		}
		if err := adminSrv.Start(); err != nil {
			logger.Error("admin_start_failed", "event", "admin_start_failed", "error", err.Error())
			fmt.Fprintf(stderr, "yeebox-server: admin start failed: %v\n", err)
			application.Shutdown()
			return 1
		}
		logger.Info("admin_started", "event", "admin_started", "listen", adminSrv.Addr().String(), "mode", setup.adminCfg.Mode, "origin", setup.adminCfg.Origin)
	}

	var expiryStop chan struct{}
	if adminSrv == nil && setup.store != nil && setup.hostCfg.PolicyFile != "" {
		expiryStop = make(chan struct{})
		defer close(expiryStop)
		go runExpiryLoop(setup, application, logger.Info, expiryStop)
	}

	events, stopSignals := watchSignals()
	defer stopSignals()
	shutdown := func() {
		if adminSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = adminSrv.Shutdown(ctx)
			cancel()
		}
		application.Shutdown()
		if adminSrv != nil {
			// Capture the last bytes and close events produced during drain.
			adminSrv.CollectNow()
		}
	}
	for {
		ev, ok := <-events
		if !ok {
			shutdown()
			return 0
		}
		if ev == signalReload {
			if setup.store != nil && setup.hostCfg.PolicyFile != "" {
				if err := reloadAccessCertificate(configPath, setup.store, application); err != nil {
					logger.Error("reload_failed", "event", "reload_failed", "error", err.Error())
				} else {
					logger.Info("reload_ok", "event", "reload_ok")
				}
			} else if err := application.Reload(configPath); err != nil {
				// Reload already logged reload_failed and kept the old config.
			}
			continue
		}
		// Shutdown signal: drain active sessions in the background; a second
		// signal forces immediate exit with a non-zero status.
		done := make(chan struct{})
		go func() {
			shutdown()
			close(done)
		}()
		select {
		case <-done:
			return 0
		case <-events:
			logger.Warn("forced_exit", "event", "forced_exit", "code", "SECOND_SIGNAL")
			return 1
		}
	}
}

// ---- admin init / db-init ----

func runAdmin(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "init" {
		fmt.Fprintln(stderr, "Usage: yeebox-server admin init -admin-config PATH [-username NAME] [-display-name NAME] [-password-file PATH]")
		return 2
	}
	fs := flag.NewFlagSet("admin init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adminConfigPath := fs.String("admin-config", "", "path to admin config")
	username := fs.String("username", "", "first administrator username")
	displayName := fs.String("display-name", "", "display name")
	passwordFile := fs.String("password-file", "", "read initial password from file (otherwise prompt)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: yeebox-server admin init -admin-config PATH [-username NAME] [-display-name NAME] [-password-file PATH]")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "yeebox-server: admin init: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if strings.TrimSpace(*adminConfigPath) == "" {
		fmt.Fprintln(stderr, "yeebox-server: admin init: -admin-config PATH is required")
		return 2
	}
	cfg, err := admin.LoadConfig(*adminConfigPath)
	if err != nil {
		fmt.Fprintf(stderr, "yeebox-server: admin init failed: %v\n", err)
		return 1
	}
	accounts, err := admin.OpenAccounts(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(stderr, "yeebox-server: admin init failed: %v\n", err)
		return 1
	}
	if accounts.Count() > 0 {
		fmt.Fprintf(stderr, "yeebox-server: admin init failed: management accounts are already initialised\n")
		return 1
	}
	reader := bufio.NewReader(os.Stdin)
	user := strings.TrimSpace(*username)
	if user == "" {
		fmt.Fprint(stderr, "Username: ")
		line, _ := reader.ReadString('\n')
		user = strings.TrimSpace(line)
	}
	var password string
	if strings.TrimSpace(*passwordFile) != "" {
		password, err = readPasswordFile(*passwordFile)
		if err != nil {
			fmt.Fprintf(stderr, "yeebox-server: admin init failed: %v\n", err)
			return 1
		}
	} else {
		fmt.Fprint(stderr, "Password (12-128 chars): ")
		line1, _ := reader.ReadString('\n')
		fmt.Fprint(stderr, "Repeat password: ")
		line2, _ := reader.ReadString('\n')
		password = strings.TrimRight(line1, "\r\n")
		if password != strings.TrimRight(line2, "\r\n") {
			fmt.Fprintln(stderr, "yeebox-server: admin init failed: passwords do not match")
			return 1
		}
	}
	acc, err := admin.InitFirstAdmin(accounts, user, strings.TrimSpace(*displayName), password)
	if err != nil {
		fmt.Fprintf(stderr, "yeebox-server: admin init failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "admin created: username=%s role=%s (no default password)\n", acc.Username, acc.Role)
	fmt.Fprintln(stdout, "Next: restart or start yeebox-server serve with the same -admin-config, then sign in with username and password.")
	return 0
}

func runDBInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("db-init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to managed host config")
	adminConfigPath := fs.String("admin-config", "", "path to admin config (provides stateDir)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: yeebox-server db-init -config PATH -admin-config PATH")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || strings.TrimSpace(*configPath) == "" || strings.TrimSpace(*adminConfigPath) == "" {
		fmt.Fprintln(stderr, "Usage: yeebox-server db-init -config PATH -admin-config PATH")
		return 2
	}
	host, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "yeebox-server: db-init failed: %v\n", err)
		return 1
	}

	adminCfg, err := admin.LoadConfig(*adminConfigPath)
	if err != nil {
		fmt.Fprintf(stderr, "yeebox-server: db-init failed: %v\n", err)
		return 1
	}
	if err := adminCfg.ValidateAgainstHost(host); err != nil {
		fmt.Fprintf(stderr, "yeebox-server: db-init failed: %v\n", err)
		return 1
	}
	dir := adminCfg.StateDir
	policyPath := storage.Path(dir)
	if resolvePolicyPath(host, *configPath) != policyPath {
		fmt.Fprintln(stderr, "expected policyFile:", policyPath)
		return 1
	}
	store, err := policy.Init(dir, host, policy.NewInitial(host))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "SQLite initialized: %s (version %d, 0 devices)\n", policyPath, store.Version())
	return 0
}
