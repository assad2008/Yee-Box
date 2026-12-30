package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"time"
)

const (
	SessionIdleTTL     = 30 * time.Minute
	SessionAbsoluteTTL = 12 * time.Hour
	ReauthTTL          = 5 * time.Minute
)

// Session is one authenticated management browser session.
type Session struct {
	ID                string
	TokenHash         string
	AccountID         string
	Username          string
	DisplayName       string
	Role              string
	Groups            []string
	CSRF              string
	CreatedAt         time.Time
	LastSeen          time.Time
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	ReauthUntil       time.Time
	ClientIP          string
}

// SessionStore holds active management sessions keyed by token hash.
type SessionStore struct {
	mu      sync.Mutex
	byToken map[string]*Session
	byID    map[string]*Session
	now     func() time.Time
}

// NewSessionStore creates an empty session store.
func NewSessionStore(now func() time.Time) *SessionStore {
	if now == nil {
		now = time.Now
	}
	return &SessionStore{byToken: map[string]*Session{}, byID: map[string]*Session{}, now: now}
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// Create creates a session for an authenticated account.
func (s *SessionStore) Create(acc Account, csrfSeed, clientIP string) (string, *Session, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", nil, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return "", nil, err
	}
	idSuffix, err := randomToken(9)
	if err != nil {
		return "", nil, err
	}
	now := s.now().UTC()
	sess := &Session{
		ID: "ms_" + idSuffix, TokenHash: hashToken(token),
		AccountID: acc.ID, Username: acc.Username, DisplayName: acc.DisplayName,
		Role: acc.Role, Groups: append([]string{}, acc.Groups...),
		CSRF:      csrf,
		CreatedAt: now, LastSeen: now,
		IdleExpiresAt: now.Add(SessionIdleTTL), AbsoluteExpiresAt: now.Add(SessionAbsoluteTTL),
		ClientIP: clientIP,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byToken[sess.TokenHash] = sess
	s.byID[sess.ID] = sess
	return token, sess, nil
}

// Lookup returns a copy of the session for token if still valid.
func (s *SessionStore) Lookup(token string) (*Session, bool) {
	if token == "" {
		return nil, false
	}
	h := hashToken(token)
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byToken[h]
	if sess == nil {
		return nil, false
	}
	if !now.Before(sess.AbsoluteExpiresAt) || !now.Before(sess.IdleExpiresAt) {
		delete(s.byToken, sess.TokenHash)
		delete(s.byID, sess.ID)
		return nil, false
	}
	cp := *sess
	cp.Groups = append([]string{}, sess.Groups...)
	return &cp, true
}

// Touch extends the idle deadline when activity is not a background poll.
func (s *SessionStore) Touch(id string) {
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byID[id]
	if sess == nil {
		return
	}
	sess.LastSeen = now
	idle := now.Add(SessionIdleTTL)
	if idle.After(sess.AbsoluteExpiresAt) {
		idle = sess.AbsoluteExpiresAt
	}
	sess.IdleExpiresAt = idle
}

// SetReauth records successful re-authentication for 5 minutes.
func (s *SessionStore) SetReauth(id string) time.Time {
	now := s.now().UTC()
	until := now.Add(ReauthTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess := s.byID[id]; sess != nil {
		sess.ReauthUntil = until
	}
	return until
}

// ReauthValid reports whether the session re-authenticated within 5 minutes.
func (s *SessionStore) ReauthValid(sess *Session) bool {
	if sess == nil {
		return false
	}
	return s.now().UTC().Before(sess.ReauthUntil)
}

// Delete removes a session by token hash.
func (s *SessionStore) DeleteByToken(token string) {
	h := hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess := s.byToken[h]; sess != nil {
		delete(s.byToken, h)
		delete(s.byID, sess.ID)
	}
}

// RevokeByID removes a session by public id.
func (s *SessionStore) RevokeByID(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byID[id]
	if sess == nil {
		return false
	}
	delete(s.byID, id)
	delete(s.byToken, sess.TokenHash)
	return true
}

// RevokeAccount removes all sessions of an account, optionally keeping one id.
func (s *SessionStore) RevokeAccount(accountID, keepID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var revoked []string
	for id, sess := range s.byID {
		if sess.AccountID == accountID && id != keepID {
			revoked = append(revoked, id)
			delete(s.byID, id)
			delete(s.byToken, sess.TokenHash)
		}
	}
	return revoked
}

// GetByID returns a copy of a session by public id.
func (s *SessionStore) GetByID(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byID[id]
	if sess == nil {
		return Session{}, false
	}
	cp := *sess
	cp.CSRF = ""
	cp.TokenHash = ""
	cp.Groups = append([]string{}, sess.Groups...)
	return cp, true
}

// ListAll returns all active sessions newest first (sanitised).
func (s *SessionStore) ListAll() []Session {
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Session{}
	for id, sess := range s.byID {
		if !now.Before(sess.AbsoluteExpiresAt) || !now.Before(sess.IdleExpiresAt) {
			delete(s.byID, id)
			delete(s.byToken, sess.TokenHash)
			continue
		}
		cp := *sess
		cp.CSRF = ""
		cp.TokenHash = ""
		cp.Groups = append([]string{}, sess.Groups...)
		out = append(out, cp)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].CreatedAt.After(out[j-1].CreatedAt); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// ListByAccount returns active sessions of an account newest first.
func (s *SessionStore) ListByAccount(accountID string) []Session {
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Session{}
	for id, sess := range s.byID {
		if sess.AccountID != accountID {
			continue
		}
		if !now.Before(sess.AbsoluteExpiresAt) || !now.Before(sess.IdleExpiresAt) {
			delete(s.byID, id)
			delete(s.byToken, sess.TokenHash)
			continue
		}
		cp := *sess
		cp.CSRF = "" // never list CSRF secrets
		cp.TokenHash = ""
		cp.Groups = append([]string{}, sess.Groups...)
		out = append(out, cp)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].CreatedAt.After(out[j-1].CreatedAt); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// Prune removes expired sessions.
func (s *SessionStore) Prune() int {
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.byID {
		if !now.Before(sess.AbsoluteExpiresAt) || !now.Before(sess.IdleExpiresAt) {
			delete(s.byID, id)
			delete(s.byToken, sess.TokenHash)
			n++
		}
	}
	return n
}
