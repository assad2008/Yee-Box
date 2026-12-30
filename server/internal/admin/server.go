package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"yeebox/server/internal/app"
	"yeebox/server/internal/audit"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/telemetry"
)

// Deps are the collaborators required to build the admin server.
type Deps struct {
	Config    *Config
	App       *app.App
	Store     *policy.Store
	Audit     *audit.Log
	Telemetry *telemetry.Collector
	Accounts  *Accounts
	Version   string
	Logger    *slog.Logger
	Now       func() time.Time
	// ReloadAccessCertificate reloads the host access certificate files and
	// applies the compiled policy to the relay app. Used by certificate reload.
	ReloadAccessCertificate func() error
}

// Server is the embedded HTTPS management server.
type Server struct {
	db               *sql.DB
	cfg              *Config
	app              *app.App
	store            *policy.Store
	audit            *audit.Log
	telemetry        *telemetry.Collector
	accounts         *Accounts
	sessions         *SessionStore
	version          string
	log              *slog.Logger
	now              func() time.Time
	startedAt        time.Time
	reloadAccessCert func() error

	tlsConfig *tls.Config
	httpSrv   *http.Server
	ln        net.Listener
	root      http.Handler
	apiMux    *http.ServeMux

	verifySem chan struct{}
	limiter   *loginLimiter

	mu            sync.Mutex
	previews      map[string]*previewRecord
	actionPrevs   map[string]*actionPreview
	operations    map[string]*Operation
	opOrder       []string
	idem          map[string]*idempotencyRecord
	pending       map[string]*pendingChange
	changeHistory []*ChangeRecord
	exports       map[string]*ExportRecord
	previewSeq    uint64
	actionSeq     uint64
	opSeq         uint64
	exportSeq     uint64

	collectMu         sync.Mutex
	accounting        accounting
	writeFrozenReason string
	expirySig         string

	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	started  bool
	startMu  sync.Mutex
}

// New builds the admin server, opening default stores when omitted.
func New(deps Deps) (*Server, error) {
	if deps.Config == nil {
		return nil, fmt.Errorf("admin: nil config")
	}
	if deps.Store == nil {
		return nil, fmt.Errorf("admin: nil policy store")
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	accounts := deps.Accounts
	if accounts == nil {
		var err error
		accounts, err = OpenAccounts(deps.Config.StateDir)
		if err != nil {
			return nil, err
		}
		accounts.now = now
	}
	auditLog := deps.Audit
	if auditLog == nil {
		var err error
		auditLog, err = audit.Open(deps.Config.StateDir)
		if err != nil {
			return nil, err
		}
	}
	tel := deps.Telemetry
	if tel == nil {
		tel = telemetry.New(now)
	}
	if deps.App != nil && deps.Store != nil && !deps.Store.Ephemeral() {
		deps.App.SetDomainStore(deps.Store)
	}
	s := &Server{
		db: accounts.db, cfg: deps.Config, app: deps.App, store: deps.Store, audit: auditLog,
		telemetry: tel, accounts: accounts, sessions: NewSessionStore(now),
		version: deps.Version, log: logger, now: now, startedAt: now().UTC(),
		reloadAccessCert: deps.ReloadAccessCertificate,
		verifySem:        make(chan struct{}, 4),
		limiter:          newLoginLimiter(now),
		previews:         map[string]*previewRecord{}, actionPrevs: map[string]*actionPreview{},
		operations: map[string]*Operation{}, idem: map[string]*idempotencyRecord{},
		pending: map[string]*pendingChange{}, exports: map[string]*ExportRecord{},
		stopCh: make(chan struct{}),
	}
	if err := s.cfg.ValidateAgainstHost(s.store.Host()); err != nil {
		return nil, err
	}
	s.tlsConfig = s.cfg.TLSConfig()
	s.apiMux = http.NewServeMux()
	s.registerRoutes()
	s.root = s.withGlobal(s.apiMux)
	s.installTelemetryConfig()
	if err := tel.Restore(s.db); err != nil {
		return nil, err
	}
	s.accounting.gap = !tel.LastSampleAt().IsZero()
	if err := s.loadRecords(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) installTelemetryConfig() {
	p := s.store.Current()
	rules := make([]telemetry.Rule, 0, len(p.AlertRules))
	for _, r := range p.AlertRules {
		rules = append(rules, telemetry.Rule{
			ID: r.ID, Name: r.Name, Metric: r.Metric, Enabled: r.Enabled, Severity: r.Severity,
			Scope: r.Scope, Target: r.Target, Threshold: r.Threshold, DurationSec: r.DurationSec,
			RecoverySec: r.RecoverySec, Channels: append([]string(nil), r.Channels...),
		})
	}
	s.telemetry.SetRules(rules)
	chs := make([]telemetry.ChannelConfig, 0, len(s.cfg.WebhookChannels))
	for _, ch := range s.cfg.WebhookChannels {
		chs = append(chs, telemetry.ChannelConfig{ID: ch.ID, Name: ch.Name, URL: ch.URL, Secret: ch.Secret})
	}
	s.telemetry.SetChannels(chs)
	s.telemetry.UsageDailyLimit = int64(p.Node.UsageAlertDailyGiB) << 30
	s.telemetry.UsageMonthlyLimit = int64(p.Node.UsageAlertMonthlyGiB) << 30
}

// Handler returns the root HTTP handler (useful for tests).
func (s *Server) Handler() http.Handler { return s.root }

// TLSConfig returns the listener TLS configuration.
func (s *Server) TLSConfig() *tls.Config { return s.tlsConfig }

// Start opens the loopback HTTPS listener and background sampler.
func (s *Server) Start() error {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	if s.started {
		return nil
	}
	ln, err := net.Listen("tcp", s.cfg.ListenAddr.String())
	if err != nil {
		return err
	}
	s.ln = ln
	s.httpSrv = &http.Server{
		Handler:           s.root,
		TLSConfig:         s.tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	s.db.SetMaxIdleConns(1)
	s.started = true
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := s.httpSrv.ServeTLS(ln, "", ""); err != nil && err != http.ErrServerClosed {
			s.log.Error("admin_serve_error", "event", "admin_serve_error", "error", err.Error())
		}
	}()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ticker.C:
				s.CollectNow()
				s.sessions.Prune()
				s.expireExpiredDevices()
			}
		}
	}()
	return nil
}

// Addr returns the bound listener address after Start.
func (s *Server) Addr() net.Addr {
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Shutdown stops the listener, background sampler and flushes audit.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.startMu.Lock()
	started := s.started
	srv := s.httpSrv
	s.startMu.Unlock()
	var err error
	if started && srv != nil {
		err = srv.Shutdown(ctx)
	}
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		if err == nil {
			err = ctx.Err()
		}
	}
	if started {
		s.CollectNow()
		s.db.SetMaxIdleConns(0)
	}
	return err
}

// ---- middleware & response helpers ----

type ctxKey int

const (
	ctxRequestID ctxKey = iota + 1
	ctxAuth
)

type AuthContext struct {
	Session *Session
	Account Account
}

func requestIDFrom(r *http.Request) string {
	if v, ok := r.Context().Value(ctxRequestID).(string); ok {
		return v
	}
	return ""
}

func authFrom(r *http.Request) *AuthContext {
	if v, ok := r.Context().Value(ctxAuth).(*AuthContext); ok {
		return v
	}
	return nil
}

func newRequestID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "req_unknown"
	}
	return "req_" + hex.EncodeToString(b)
}

// stripBossAPIPrefix lets the public reverse-proxy entry expose the API under
// /boss/api/v1/... while the internal routes remain /api/v1/... .
func stripBossAPIPrefix(r *http.Request) *http.Request {
	if !strings.HasPrefix(r.URL.Path, "/boss/api/") {
		return r
	}
	clone := new(http.Request)
	*clone = *r
	u := *r.URL
	u.Path = strings.TrimPrefix(u.Path, "/boss")
	clone.URL = &u
	return clone
}

func (s *Server) withGlobal(next http.Handler) http.Handler {
	allowedHosts := map[string]bool{
		strings.ToLower(s.cfg.Listen):         true,
		strings.ToLower(s.cfg.OriginURL.Host): true,
	}
	origin := strings.TrimSuffix(s.cfg.Origin, "/")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = stripBossAPIPrefix(r)
		reqID := newRequestID()
		r = r.WithContext(context.WithValue(r.Context(), ctxRequestID, reqID))
		h := w.Header()
		h.Set("X-Request-Id", reqID)
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		host := strings.ToLower(r.Host)
		if !allowedHosts[host] {
			s.writeError(w, r, http.StatusBadRequest, "BAD_HOST", "unexpected Host header", "", "")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			switch r.Method {
			case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				if origin == "" || r.Header.Get("Origin") != origin {
					s.writeError(w, r, http.StatusForbidden, "ORIGIN_FORBIDDEN", "write requests require the configured Origin", "", "")
					return
				}
			}
			// Limit body size before handlers.
			limit := int64(MaxBodyBytes)
			if r.URL.Path == "/api/v1/imports/validate" {
				limit = MaxImportBytes
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) writeJSON(w http.ResponseWriter, r *http.Request, status int, payload map[string]any) {
	if payload == nil {
		payload = map[string]any{}
	}
	if _, ok := payload["requestId"]; !ok {
		payload["requestId"] = requestIDFrom(r)
	}
	if _, ok := payload["sampledAt"]; !ok {
		payload["sampledAt"] = s.now().UTC().Format(time.RFC3339)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := jsonNewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(payload)
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, status int, code, message, field, suggestion string) {
	body := map[string]any{
		"code": code, "message": message, "requestId": requestIDFrom(r),
		"sampledAt": s.now().UTC().Format(time.RFC3339),
	}
	if field != "" {
		body["field"] = field
	}
	if suggestion != "" {
		body["suggestion"] = suggestion
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := jsonNewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(body)
}

// decodeStrictBody decodes a JSON body into dst with strict duplicate/unknown
// key rejection and a size limit.
func (s *Server) decodeStrictBody(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) bool {
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		s.writeError(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json", "", "")
		return false
	}
	raw, err := readLimited(r.Body, maxBytes)
	if err != nil {
		s.writeError(w, r, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "request body exceeds limit", "", "")
		return false
	}
	if err := decodeStrictJSON(raw, dst); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid request body", "", err.Error())
		return false
	}
	return true
}

// requireSession authenticates the cookie session, enforces CSRF, read-only
// mode and account revocation checks, then invokes next.
func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(CookieName)
		if err != nil || cookie.Value == "" {
			s.writeError(w, r, http.StatusUnauthorized, "SESSION_REQUIRED", "authentication required", "", "")
			return
		}
		sess, ok := s.sessions.Lookup(cookie.Value)
		if !ok {
			s.clearCookie(w)
			s.writeError(w, r, http.StatusUnauthorized, "SESSION_EXPIRED", "session expired or invalid", "", "sign in again")
			return
		}
		acc, ok := s.accounts.Get(sess.AccountID)
		if !ok || acc.Disabled || acc.PendingActivation {
			s.sessions.RevokeByID(sess.ID)
			s.clearCookie(w)
			s.writeError(w, r, http.StatusUnauthorized, "SESSION_REVOKED", "account is no longer active", "", "")
			return
		}
		safe := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
		if !safe {
			hdr := r.Header.Get("X-CSRF-Token")
			if hdr == "" || subtle.ConstantTimeCompare([]byte(hdr), []byte(sess.CSRF)) != 1 {
				s.writeError(w, r, http.StatusForbidden, "CSRF_INVALID", "missing or invalid CSRF token", "", "")
				return
			}
		}
		if s.cfg.Mode == ModeReadOnly && !safe && !readOnlyAllowed(r.URL.Path) {
			s.writeError(w, r, http.StatusForbidden, "READ_ONLY_MODE", "management server is read-only", "", "")
			return
		}
		// Refresh identity fields from the live account.
		live := *sess
		live.Role = acc.Role
		live.Groups = append([]string{}, acc.Groups...)
		live.DisplayName = acc.DisplayName
		live.Username = acc.Username
		ctx := &AuthContext{Session: &live, Account: acc}
		if safe == false || r.Header.Get("X-YB-Poll") == "" {
			s.sessions.Touch(sess.ID)
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxAuth, ctx)))
	}
}

func readOnlyAllowed(path string) bool {
	allowed := []string{
		"/api/v1/auth/logout", "/api/v1/auth/reauth", "/api/v1/me/preferences",
		"/api/v1/me/password", "/api/v1/me/sessions/", "/api/v1/changes/preview",
		"/api/v1/actions/preview", "/api/v1/access/simulate", "/api/v1/diagnostics/check",
		"/api/v1/diagnostics/package", "/api/v1/imports/validate",
	}
	for _, p := range allowed {
		if path == p || strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func (s *Server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/", MaxAge: -1, Secure: true,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) registerRoutes() {
	m := s.apiMux
	// Authentication and self-service.
	m.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	m.HandleFunc("POST /api/v1/auth/activate", s.handleActivate)
	m.HandleFunc("GET /api/v1/auth/session", s.requireSession(s.handleAuthSession))
	m.HandleFunc("POST /api/v1/auth/logout", s.requireSession(s.handleLogout))
	m.HandleFunc("POST /api/v1/auth/reauth", s.requireSession(s.handleReauth))
	m.HandleFunc("GET /api/v1/me/sessions", s.requireSession(s.handleMeSessions))
	m.HandleFunc("DELETE /api/v1/me/sessions/{id}", s.requireSession(s.handleMeSessionRevoke))
	m.HandleFunc("PUT /api/v1/me/password", s.requireSession(s.handleMePassword))
	m.HandleFunc("PUT /api/v1/me/preferences", s.requireSession(s.handleMePreferences))
	m.HandleFunc("GET /api/v1/health", s.handleHealth)

	// Reads.
	m.HandleFunc("GET /api/v1/capabilities", s.requireSession(s.handleCapabilities))
	m.HandleFunc("GET /api/v1/overview", s.requireSession(s.handleOverview))
	m.HandleFunc("GET /api/v1/search", s.requireSession(s.handleSearch))
	m.HandleFunc("GET /api/v1/devices", s.requireSession(s.handleDevices))
	m.HandleFunc("GET /api/v1/devices/{id}", s.requireSession(s.handleDeviceDetail))
	m.HandleFunc("GET /api/v1/groups", s.requireSession(s.handleGroups))
	m.HandleFunc("GET /api/v1/groups/{id}", s.requireSession(s.handleGroupDetail))
	m.HandleFunc("GET /api/v1/templates", s.requireSession(s.handleTemplates))
	m.HandleFunc("GET /api/v1/entries", s.requireSession(s.handleEntries))
	m.HandleFunc("GET /api/v1/entries/{id}", s.requireSession(s.handleEntryDetail))
	m.HandleFunc("GET /api/v1/rules", s.requireSession(s.handleRules))
	m.HandleFunc("GET /api/v1/ports", s.requireSession(s.handlePorts))
	m.HandleFunc("GET /api/v1/port-pools", s.requireSession(s.handlePortPools))
	m.HandleFunc("GET /api/v1/access-policies", s.requireSession(s.handleAccessPolicies))
	m.HandleFunc("POST /api/v1/access/simulate", s.requireSession(s.handleAccessSimulate))
	m.HandleFunc("GET /api/v1/blocks", s.requireSession(s.handleBlocks))
	m.HandleFunc("GET /api/v1/sessions", s.requireSession(s.handleSessions))
	m.HandleFunc("GET /api/v1/sessions/{ref}", s.requireSession(s.handleSessionDetail))
	m.HandleFunc("GET /api/v1/connections", s.requireSession(s.handleConnections))
	m.HandleFunc("GET /api/v1/traffic", s.requireSession(s.handleTraffic))
	m.HandleFunc("GET /api/v1/limits", s.requireSession(s.handleLimits))
	m.HandleFunc("GET /api/v1/events", s.requireSession(s.handleEvents))
	m.HandleFunc("POST /api/v1/diagnostics/check", s.requireSession(s.handleDiagnosticsCheck))
	m.HandleFunc("POST /api/v1/diagnostics/package", s.requireSession(s.handleDiagnosticsPackage))
	m.HandleFunc("GET /api/v1/alerts", s.requireSession(s.handleAlerts))
	m.HandleFunc("GET /api/v1/alert-rules", s.requireSession(s.handleAlertRules))
	m.HandleFunc("GET /api/v1/channels", s.requireSession(s.handleChannels))
	m.HandleFunc("GET /api/v1/deliveries", s.requireSession(s.handleDeliveries))
	m.HandleFunc("GET /api/v1/maintenance", s.requireSession(s.handleMaintenance))
	m.HandleFunc("GET /api/v1/operations", s.requireSession(s.handleOperations))
	m.HandleFunc("GET /api/v1/operations/{id}", s.requireSession(s.handleOperationDetail))
	m.HandleFunc("GET /api/v1/node", s.requireSession(s.handleNode))
	m.HandleFunc("GET /api/v1/certificates", s.requireSession(s.handleCertificates))
	m.HandleFunc("GET /api/v1/accounts", s.requireSession(s.handleAccounts))
	m.HandleFunc("GET /api/v1/roles", s.requireSession(s.handleRoles))
	m.HandleFunc("GET /api/v1/audit", s.requireSession(s.handleAudit))
	m.HandleFunc("GET /api/v1/backups", s.requireSession(s.handleBackups))
	m.HandleFunc("GET /api/v1/changes", s.requireSession(s.handleChanges))
	m.HandleFunc("GET /api/v1/changes/{id}/diff", s.requireSession(s.handleChangeDiff))
	m.HandleFunc("GET /api/v1/policy/version", s.requireSession(s.handlePolicyVersion))
	m.HandleFunc("GET /api/v1/exports", s.requireSession(s.handleExports))
	m.HandleFunc("GET /api/v1/exports/{id}/download", s.requireSession(s.handleExportDownload))

	// Writes.
	m.HandleFunc("POST /api/v1/changes/preview", s.requireSession(s.handleChangesPreview))
	m.HandleFunc("POST /api/v1/changes/apply", s.requireSession(s.handleChangesApply))
	m.HandleFunc("POST /api/v1/changes/{id}/approve", s.requireSession(s.handleChangeApprove))
	m.HandleFunc("POST /api/v1/changes/{id}/reject", s.requireSession(s.handleChangeReject))
	m.HandleFunc("POST /api/v1/changes/{id}/withdraw", s.requireSession(s.handleChangeWithdraw))
	m.HandleFunc("POST /api/v1/actions/preview", s.requireSession(s.handleActionsPreview))
	m.HandleFunc("POST /api/v1/actions/execute", s.requireSession(s.handleActionsExecute))
	m.HandleFunc("POST /api/v1/operations/{id}/cancel", s.requireSession(s.handleOperationCancel))
	m.HandleFunc("POST /api/v1/imports/validate", s.requireSession(s.handleImportsValidate))
	m.HandleFunc("POST /api/v1/exports", s.requireSession(s.handleExportsCreate))

	// Static UI and root redirect.
	m.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "endpoint not found", "", "")
	})
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/boss/", http.StatusFound)
	})
	m.HandleFunc("GET /boss", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/boss/", http.StatusFound)
	})
	m.HandleFunc("GET /boss/", s.serveStatic)
	m.HandleFunc("GET /boss/app.css", s.serveStatic)
	m.HandleFunc("GET /boss/app.js", s.serveStatic)
	m.HandleFunc("GET /boss/favicon.svg", s.serveStatic)
	m.HandleFunc("GET /boss/login", s.serveStatic)
	// Legacy /admin/ alias kept for existing bookmarks and links.
	m.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/boss/", http.StatusFound)
	})
	m.HandleFunc("GET /admin/", s.serveStatic)
	m.HandleFunc("GET /admin/app.css", s.serveStatic)
	m.HandleFunc("GET /admin/app.js", s.serveStatic)
	m.HandleFunc("GET /admin/favicon.svg", s.serveStatic)
	m.HandleFunc("GET /admin/login", s.serveStatic)
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "endpoint not found", "", "")
			return
		}
		http.NotFound(w, r)
	})
}
