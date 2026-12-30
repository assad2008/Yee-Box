package admin

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"yeebox/server/internal/audit"
	"yeebox/server/internal/protocol"
)

const (
	loginMaxAccount = 5
	loginMaxGlobal  = 50
	loginWindow     = 5 * time.Minute
	accountLockDur  = 5 * time.Minute
)

func userJSON(acc Account, csrf string) map[string]any {
	out := map[string]any{
		"id": acc.ID, "username": acc.Username, "displayName": acc.DisplayName,
		"role": acc.Role, "groups": acc.Groups, "preferences": acc.Preferences,
		"disabled": acc.Disabled, "pendingActivation": acc.PendingActivation,
		"lastLoginAt": acc.LastLoginAt,
	}
	if csrf != "" {
		out["csrfToken"] = csrf
	}
	return out
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid request body", "", err.Error())
		return
	}
	if err := hasOnlyKeys(m, "username", "password"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	if err := requireKeys(m, "username", "password"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	username, err1 := decodeStringField(m, "username", true)
	password, err2 := decodeStringField(m, "password", true)
	if err1 != nil || err2 != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "username and password must be strings", "", "")
		return
	}
	if len(username) > 64 || len(password) > 256 {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "credentials too long", "", "")
		return
	}
	now := s.now()
	if blocked, retry := s.limiter.Blocked("global", loginMaxGlobal, time.Minute); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		s.writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "too many login attempts", "", "try again later")
		return
	}
	if blocked, retry := s.limiter.Blocked("acct:"+username, loginMaxAccount, loginWindow); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		s.writeError(w, r, http.StatusTooManyRequests, "ACCOUNT_LOCKED", "account temporarily locked after repeated failures", "", "try again later")
		return
	}
	acc, found := s.accounts.GetByUsername(username)
	if found && acc.LockedUntil != "" {
		if until, err := time.Parse(time.RFC3339, acc.LockedUntil); err == nil && now.Before(until) {
			retry := until.Sub(now)
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
			s.writeError(w, r, http.StatusTooManyRequests, "ACCOUNT_LOCKED", "account temporarily locked", "", "try again later")
			return
		}
	}
	fail := func(reason string) {
		s.limiter.Add("global")
		s.limiter.Add("acct:" + username)
		if found {
			_, _ = s.accounts.RecordLoginFailure(acc.ID, loginMaxAccount, accountLockDur, now)
		}
		_, _ = s.audit.Append(audit.Entry{
			Actor: username, Action: "auth.login_failed", Target: username,
			Result: "failure", Error: reason, Scope: "auth", RequestID: requestIDFrom(r),
		})
		s.writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "用户名或密码错误", "", "")
	}
	if !found {
		// Equalise PBKDF2 work for unknown usernames.
		_ = s.verifyPasswordLimited(r, dummyPasswordHash, password)
		fail("unknown_account")
		return
	}
	if acc.PasswordHash == "" || acc.PendingActivation {
		_ = s.verifyPasswordLimited(r, dummyPasswordHash, password)
		fail("pending_activation")
		return
	}
	if acc.Disabled {
		_ = s.verifyPasswordLimited(r, dummyPasswordHash, password)
		fail("disabled")
		return
	}
	if !s.verifyPasswordLimited(r, acc.PasswordHash, password) {
		fail("bad_password")
		return
	}
	if err := s.accounts.RecordLoginSuccess(acc.ID, now); err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to record login", "", "")
		return
	}
	s.limiter.Reset("acct:" + username)
	if fresh, ok := s.accounts.Get(acc.ID); ok {
		acc = fresh
	}
	token, sess, err := s.sessions.Create(acc, "", parseIP(r.RemoteAddr))
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to create session", "", "")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Expires: sess.AbsoluteExpiresAt,
	})
	_, _ = s.audit.Append(audit.Entry{
		Actor: acc.Username, Role: acc.Role, Action: "auth.login", Target: acc.Username,
		Scope: "auth", Result: "success", RequestID: requestIDFrom(r),
	})
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"user": userJSON(acc, sess.CSRF), "csrfToken": sess.CSRF,
		"sessionId": sess.ID, "expiresAt": sess.AbsoluteExpiresAt.UTC().Format(time.RFC3339),
		"reauth": false, "policyVersion": s.store.Version(), "etag": s.store.ETag(),
		"mode": s.cfg.Mode,
	})
}

// dummyPasswordHash is a valid PBKDF2 verifier used to equalise login timing
// for unknown accounts (random password, never matches).
var dummyPasswordHash = func() string {
	h, err := encodePassword("dummy-password-not-used-anywhere", PBPKDF2Iterations)
	if err != nil {
		return "pbkdf2-sha256$1$YWJjZGVmZ2hpamtsbW5vcA$YWJjZGVmZ2hpamtsbW5vcGFiY2RlZmdoaWprbG1u"
	}
	return h
}()

// readBodyForObject reads a limited body for generic strict-object parsing.
// It writes an error response and returns a nil error only when successful.
func readBodyForObject(w http.ResponseWriter, r *http.Request, s *Server) ([]byte, error) {
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		s.writeError(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json", "", "")
		return nil, fmt.Errorf("content type")
	}
	raw, err := readLimited(r.Body, MaxBodyBytes)
	if err != nil {
		if err == errBodyTooLarge {
			s.writeError(w, r, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "request body exceeds limit", "", "")
		} else {
			s.writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "could not read request body", "", "")
		}
		return nil, err
	}
	return raw, nil
}

func (s *Server) handleActivate(w http.ResponseWriter, r *http.Request) {
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid request body", "", err.Error())
		return
	}
	if err := hasOnlyKeys(m, "username", "code", "password"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	if err := requireKeys(m, "username", "code", "password"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	username, _ := decodeStringField(m, "username", true)
	code, _ := decodeStringField(m, "code", true)
	password, _ := decodeStringField(m, "password", true)
	if err := ValidatePassword(password); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "password", "")
		return
	}
	if len(username) > 64 || len(code) > 256 {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid activation input", "", "")
		return
	}
	now := s.now()
	if blocked, retry := s.limiter.Blocked("global", loginMaxGlobal, time.Minute); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		s.writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "too many attempts", "", "")
		return
	}
	acc, err := s.accounts.Activate(username, code, password, now)
	if err != nil {
		s.limiter.Add("global")
		_, _ = s.audit.Append(audit.Entry{
			Actor: username, Action: "auth.activate_failed", Target: username,
			Scope: "auth", Result: "failure", Error: "activation_failed", RequestID: requestIDFrom(r),
		})
		s.writeError(w, r, http.StatusUnauthorized, "ACTIVATION_FAILED", "激活码无效、已使用或已过期", "", "")
		return
	}
	_, _ = s.audit.Append(audit.Entry{
		Actor: acc.Username, Role: acc.Role, Action: "auth.activate", Target: acc.Username,
		Scope: "auth", Result: "success", RequestID: requestIDFrom(r),
	})
	s.writeJSON(w, r, http.StatusOK, map[string]any{"activated": true, "username": acc.Username})
}

func (s *Server) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	p := s.store.Current()
	reauthUntil := ""
	reauthValid := false
	if !ac.Session.ReauthUntil.IsZero() {
		reauthUntil = ac.Session.ReauthUntil.UTC().Format(time.RFC3339)
		reauthValid = s.now().Before(ac.Session.ReauthUntil)
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"user": userJSON(ac.Account, ac.Session.CSRF), "csrfToken": ac.Session.CSRF,
		"sessionId": ac.Session.ID, "reauthUntil": reauthUntil, "reauthValid": reauthValid,
		"policyVersion": p.Version, "etag": s.store.ETag(), "mode": s.cfg.Mode,
		"node":       map[string]any{"displayName": p.Node.DisplayName, "environment": p.Node.Environment, "timezone": p.Node.Timezone},
		"serverTime": s.now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if c, err := r.Cookie(CookieName); err == nil {
		s.sessions.DeleteByToken(c.Value)
	}
	s.clearCookie(w)
	_, _ = s.audit.Append(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "auth.logout",
		Target: ac.Account.Username, Scope: "auth", Result: "success", RequestID: requestIDFrom(r),
	})
	s.writeJSON(w, r, http.StatusOK, map[string]any{"loggedOut": true})
}

func (s *Server) handleReauth(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid request body", "", err.Error())
		return
	}
	if err := hasOnlyKeys(m, "password"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	password, err := decodeStringField(m, "password", true)
	if err != nil || len(password) > 256 {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "password is required", "password", "")
		return
	}
	key := "reauth:" + ac.Account.ID
	if blocked, retry := s.limiter.Blocked(key, 5, loginWindow); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		s.writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "too many verification attempts", "", "")
		return
	}
	if !s.verifyPasswordLimited(r, ac.Account.PasswordHash, password) {
		s.limiter.Add(key)
		_, _ = s.audit.Append(audit.Entry{
			Actor: ac.Account.Username, Role: ac.Account.Role, Action: "auth.reauth_failed",
			Scope: "auth", Result: "failure", RequestID: requestIDFrom(r),
		})
		s.writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "密码不正确", "password", "")
		return
	}
	s.limiter.Reset(key)
	until := s.sessions.SetReauth(ac.Session.ID)
	_, _ = s.audit.Append(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "auth.reauth",
		Scope: "auth", Result: "success", RequestID: requestIDFrom(r),
	})
	s.writeJSON(w, r, http.StatusOK, map[string]any{"reauthUntil": until.UTC().Format(time.RFC3339)})
}

func (s *Server) handleMeSessions(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	list := s.sessions.ListByAccount(ac.Account.ID)
	items := make([]map[string]any, 0, len(list))
	for _, sess := range list {
		items = append(items, map[string]any{
			"id": sess.ID, "createdAt": sess.CreatedAt.UTC().Format(time.RFC3339),
			"lastSeen":  sess.LastSeen.UTC().Format(time.RFC3339),
			"expiresAt": sess.AbsoluteExpiresAt.UTC().Format(time.RFC3339),
			"clientIp":  sess.ClientIP, "current": sess.ID == ac.Session.ID,
		})
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleMeSessionRevoke(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	id := r.PathValue("id")
	if id == ac.Session.ID {
		s.writeError(w, r, http.StatusConflict, "CANNOT_REVOKE_CURRENT", "use logout to end the current session", "", "")
		return
	}
	// Verify ownership before revoking to avoid revealing other accounts' ids.
	own := s.sessions.ListByAccount(ac.Account.ID)
	found := false
	for _, sess := range own {
		if sess.ID == id {
			found = true
			break
		}
	}
	if !found {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "session not found", "", "")
		return
	}
	if !s.sessions.RevokeByID(id) {
		s.writeError(w, r, http.StatusNotFound, "NOT_FOUND", "session not found", "", "")
		return
	}
	_, _ = s.audit.Append(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "auth.session.revoke",
		Target: id, Scope: "auth", Result: "success", RequestID: requestIDFrom(r),
	})
	s.writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true, "id": id})
}

func (s *Server) handleMePassword(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid request body", "", err.Error())
		return
	}
	if err := hasOnlyKeys(m, "currentPassword", "newPassword"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	cur, err1 := decodeStringField(m, "currentPassword", true)
	newPw, err2 := decodeStringField(m, "newPassword", true)
	if err1 != nil || err2 != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "currentPassword and newPassword are required", "", "")
		return
	}
	if err := ValidatePassword(newPw); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "newPassword", "")
		return
	}
	if !s.verifyPasswordLimited(r, ac.Account.PasswordHash, cur) {
		s.writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "当前密码不正确", "currentPassword", "")
		return
	}
	if cur == newPw {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "new password must differ from the current password", "newPassword", "")
		return
	}
	if err := s.accounts.SetPassword(ac.Account.ID, newPw); err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to update password", "", "")
		return
	}
	revoked := s.sessions.RevokeAccount(ac.Account.ID, ac.Session.ID)
	_, _ = s.audit.Append(audit.Entry{
		Actor: ac.Account.Username, Role: ac.Account.Role, Action: "auth.password_change",
		Target: ac.Account.Username, Scope: "auth", Result: "success", TargetCount: len(revoked), RequestID: requestIDFrom(r),
	})
	s.writeJSON(w, r, http.StatusOK, map[string]any{"changed": true, "revokedSessions": len(revoked)})
}

type preferencesWire struct {
	Timezone      *string       `json:"timezone"`
	Theme         *string       `json:"theme"`
	DefaultPage   *string       `json:"defaultPage"`
	Columns       *[]ColumnPref `json:"columns"`
	Notifications *[]string     `json:"notifications"`
	CollapsedMenu *bool         `json:"collapsedMenu"`
}

func (s *Server) handleMePreferences(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	raw, err := readBodyForObject(w, r, s)
	if err != nil {
		return
	}
	m, err := decodeStrictObject(raw)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid request body", "", err.Error())
		return
	}
	if err := hasOnlyKeys(m, "timezone", "theme", "defaultPage", "columns", "notifications", "collapsedMenu"); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	var wpref preferencesWire
	if err := decodeStrictJSON(raw, &wpref); err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid preferences", "", err.Error())
		return
	}
	prefs := ac.Account.Preferences
	if wpref.Timezone != nil {
		prefs.Timezone = *wpref.Timezone
	}
	if wpref.Theme != nil {
		prefs.Theme = *wpref.Theme
	}
	if wpref.DefaultPage != nil {
		prefs.DefaultPage = *wpref.DefaultPage
	}
	if wpref.Columns != nil {
		prefs.Columns = *wpref.Columns
	}
	if wpref.Notifications != nil {
		prefs.Notifications = *wpref.Notifications
	}
	if wpref.CollapsedMenu != nil {
		prefs.CollapsedMenu = *wpref.CollapsedMenu
	}
	updated, err := s.accounts.SavePreferences(ac.Account.ID, prefs)
	if err != nil {
		s.writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), "", "")
		return
	}
	s.writeJSON(w, r, http.StatusOK, map[string]any{"preferences": updated.Preferences})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	authorized := false
	if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if s.cfg.MonitorTokenHash != "" && constantTimeEqual(hashHex(token), s.cfg.MonitorTokenHash) {
			authorized = true
		}
	}
	if !authorized {
		if c, err := r.Cookie(CookieName); err == nil {
			if _, ok := s.sessions.Lookup(c.Value); ok {
				authorized = true
			}
		}
	}
	if !authorized {
		s.writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "health check requires a management session or monitor identity", "", "")
		return
	}
	last := s.telemetry.LastSampleAt()
	age := -1.0
	if !last.IsZero() {
		age = s.now().Sub(last).Seconds()
	}
	p := s.store.Current()
	policyOK := s.store != nil && p != nil
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"alive": true, "accepting": policyOK, "policyLoaded": policyOK,
		"policyVersion": s.store.Version(), "lastSampleAt": last.UTC().Format(time.RFC3339),
		"sampleAgeSec": age, "sampleFresh": age >= 0 && age <= 15,
		"mode": s.cfg.Mode,
	})
}

// helper for parsing JSON numbers in strict maps
func rawInt(m map[string]json.RawMessage, key string, required bool) (int, bool, error) {
	raw, ok := m[key]
	if !ok {
		if required {
			return 0, false, fmt.Errorf("missing required field %q", key)
		}
		return 0, false, nil
	}
	var n int
	if err := protocol.DecodeStrict(raw, &n); err != nil {
		return 0, false, fmt.Errorf("%s: %v", key, err)
	}
	return n, true, nil
}

var _ = sha256.Sum256
