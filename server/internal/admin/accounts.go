package admin

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"yeebox/server/internal/storage"

	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
)

const (
	PBPKDF2Iterations = 600000
	minPasswordLen    = 12
	maxPasswordLen    = 128
	ActivationTTL     = 15 * time.Minute
)

var (
	validUsernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{1,31}$`)
	validRoles      = map[string]string{
		"system_admin": "系统管理员",
		"device_admin": "设备管理员",
		"operator":     "运维员",
		"viewer":       "观察员",
		"auditor":      "审计员",
	}
	validDefaultPages = map[string]bool{
		"/overview": true, "/devices": true, "/entries": true, "/sessions": true,
		"/alerts": true, "/changes": true, "/audit": true, "/node": true,
	}
)

// ColumnPref stores a user's saved column selection for one table view.
type ColumnPref struct {
	View    string   `json:"view"`
	Columns []string `json:"columns"`
	Widths  []int    `json:"widths,omitempty"`
}

// Preferences are per-account display preferences.
type Preferences struct {
	Timezone      string       `json:"timezone"`
	Theme         string       `json:"theme"`
	DefaultPage   string       `json:"defaultPage"`
	Columns       []ColumnPref `json:"columns"`
	Notifications []string     `json:"notifications"`
	CollapsedMenu bool         `json:"collapsedMenu"`
}

// Account is one management identity.
type Account struct {
	ID                  string      `json:"id"`
	Username            string      `json:"username"`
	DisplayName         string      `json:"displayName"`
	Role                string      `json:"role"`
	Groups              []string    `json:"groups"`
	PasswordHash        string      `json:"passwordHash,omitempty"`
	Disabled            bool        `json:"disabled"`
	PendingActivation   bool        `json:"pendingActivation"`
	ActivationHash      string      `json:"activationHash,omitempty"`
	ActivationExpiresAt string      `json:"activationExpiresAt,omitempty"`
	FailedAttempts      int         `json:"failedAttempts,omitempty"`
	LockedUntil         string      `json:"lockedUntil,omitempty"`
	MustChangePassword  bool        `json:"mustChangePassword,omitempty"`
	CreatedAt           string      `json:"createdAt,omitempty"`
	UpdatedAt           string      `json:"updatedAt,omitempty"`
	LastLoginAt         string      `json:"lastLoginAt,omitempty"`
	Preferences         Preferences `json:"preferences"`
}

type accountsFile struct {
	Version  int       `json:"version"`
	Accounts []Account `json:"accounts"`
}

// Accounts is the persistent management account store (SQLite).
type Accounts struct {
	mu        sync.Mutex
	db        *sql.DB
	committed []byte
	accounts  map[string]*Account
	byUser    map[string]string
	now       func() time.Time
}

// DefaultPreferences returns the default display preferences.
func DefaultPreferences() Preferences {
	return Preferences{
		Timezone: "UTC", Theme: "system", DefaultPage: "/overview",
		Columns: []ColumnPref{}, Notifications: []string{"inapp"},
	}
}

// OpenAccounts loads or initialises the account store.
func OpenAccounts(stateDir string) (*Accounts, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, fmt.Errorf("accounts: empty stateDir")
	}
	db, err := storage.Open(stateDir)
	if err != nil {
		return nil, err
	}
	a := &Accounts{db: db, now: time.Now}
	var raw []byte
	err = db.QueryRow("SELECT body FROM accounts WHERE id=1").Scan(&raw)
	if err == sql.ErrNoRows {
		raw = []byte(`{"version":1,"accounts":[]}`)
	} else if err != nil {
		return nil, err
	}
	return a, a.restore(raw)
}
func (a *Accounts) restore(raw []byte) error {
	a.accounts = map[string]*Account{}
	a.byUser = map[string]string{}
	var f accountsFile
	if err := protocol.DecodeStrict(raw, &f); err != nil {
		return fmt.Errorf("accounts: invalid file: %w", err)
	}
	for i := range f.Accounts {
		acc := f.Accounts[i]
		normalizeAccount(&acc)
		if acc.ID == "" || acc.Username == "" {
			return fmt.Errorf("accounts: corrupt entry %d", i)
		}
		if _, dup := a.accounts[acc.ID]; dup {
			return fmt.Errorf("accounts: duplicate id %q", acc.ID)
		}
		if _, dup := a.byUser[acc.Username]; dup {
			return fmt.Errorf("accounts: duplicate username %q", acc.Username)
		}
		cp := acc
		a.accounts[acc.ID] = &cp
		a.byUser[acc.Username] = acc.ID
	}
	a.committed = raw
	return nil
}

func normalizeAccount(a *Account) {
	if a.Groups == nil {
		a.Groups = []string{}
	}
	if a.Preferences.Timezone == "" {
		a.Preferences.Timezone = "UTC"
	}
	if a.Preferences.Theme == "" {
		a.Preferences.Theme = "system"
	}
	if a.Preferences.DefaultPage == "" {
		a.Preferences.DefaultPage = "/overview"
	}
	if a.Preferences.Columns == nil {
		a.Preferences.Columns = []ColumnPref{}
	}
	if a.Preferences.Notifications == nil {
		a.Preferences.Notifications = []string{"inapp"}
	}
}

func (a *Accounts) saveLocked() error {
	list := make([]Account, 0, len(a.accounts))
	for _, acc := range a.accounts {
		list = append(list, *acc)
	}
	// Deterministic order by username for reproducible files/tests.
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].Username < list[j-1].Username; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
	raw, err := jsonMarshalIndent(accountsFile{Version: 1, Accounts: list})
	if err != nil {
		return err
	}
	if _, err = a.db.Exec("INSERT INTO accounts VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", raw); err != nil {
		_ = a.restore(a.committed)
		return err
	}
	a.committed = raw
	return nil
}

// ValidatePassword enforces 12..128 characters with no silent truncation.
func ValidatePassword(pw string) error {
	n := utf8.RuneCountInString(pw)
	if n < minPasswordLen {
		return fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	if n > maxPasswordLen {
		return fmt.Errorf("password must be at most %d characters", maxPasswordLen)
	}
	if strings.TrimSpace(pw) == "" {
		return fmt.Errorf("password must not be blank")
	}
	if !utf8.ValidString(pw) {
		return fmt.Errorf("password must be valid UTF-8")
	}
	return nil
}

func encodePassword(pw string, iter int) (string, error) {
	if err := ValidatePassword(pw); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", iter,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// HashPassword derives a new salted PBKDF2-HMAC-SHA256 verifier.
func HashPassword(pw string) (string, error) { return encodePassword(pw, PBPKDF2Iterations) }

// VerifyPassword constant-time verifies pw against an encoded verifier.
func VerifyPassword(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > 10000000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) != 32 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// FingerprintCert returns the lowercase SHA-256 hex fingerprint of a DER cert.
func FingerprintCert(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// IsActiveSystemAdmin reports whether acc is an enabled, activated sysadmin.
func (acc *Account) IsActiveSystemAdmin() bool {
	return acc.Role == "system_admin" && !acc.Disabled && !acc.PendingActivation
}

func (a *Accounts) nowStr() string { return a.now().UTC().Format(time.RFC3339) }

// Create adds a new account. The caller is responsible for permission checks.
func (a *Accounts) Create(acc Account, password string) (Account, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := validateAccountFields(&acc); err != nil {
		return Account{}, err
	}
	if _, dup := a.byUser[acc.Username]; dup {
		return Account{}, fmt.Errorf("username %q already exists", acc.Username)
	}
	if acc.ID == "" {
		acc.ID = policy.NewID("usr_", 8)
	} else if _, dup := a.accounts[acc.ID]; dup {
		return Account{}, fmt.Errorf("account id already exists")
	}
	if acc.DisplayName == "" {
		acc.DisplayName = acc.Username
	}
	if password != "" {
		h, err := HashPassword(password)
		if err != nil {
			return Account{}, err
		}
		acc.PasswordHash = h
		acc.PendingActivation = false
	} else {
		acc.PendingActivation = true
	}
	now := a.nowStr()
	acc.CreatedAt = now
	acc.UpdatedAt = now
	normalizeAccount(&acc)
	cp := acc
	a.accounts[acc.ID] = &cp
	a.byUser[acc.Username] = acc.ID
	if err := a.saveLocked(); err != nil {
		delete(a.accounts, acc.ID)
		delete(a.byUser, acc.Username)
		return Account{}, err
	}
	return acc, nil
}

func validateAccountFields(acc *Account) error {
	if !validUsernameRe.MatchString(acc.Username) {
		return fmt.Errorf("username must match ^[a-z0-9][a-z0-9_.-]{1,31}$")
	}
	if _, ok := validRoles[acc.Role]; !ok {
		return fmt.Errorf("invalid role %q", acc.Role)
	}
	if len(acc.DisplayName) > 64 {
		return fmt.Errorf("displayName too long")
	}
	if len(acc.Groups) > 64 {
		return fmt.Errorf("too many groups")
	}
	for i, g := range acc.Groups {
		if !protocol.ValidID(g) {
			return fmt.Errorf("groups[%d]: invalid group id", i)
		}
	}
	// Auditor is read-only and cannot be combined with writable roles; the
	// single-role model enforces this structurally.
	return nil
}

// Update replaces mutable account fields while protecting invariants.
func (a *Accounts) Update(acc Account, actorID string) (Account, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.accounts[acc.ID]
	if cur == nil {
		return Account{}, fmt.Errorf("account not found")
	}
	candidate := *cur
	candidate.DisplayName = acc.DisplayName
	candidate.Role = acc.Role
	candidate.Groups = append([]string{}, acc.Groups...)
	candidate.Disabled = acc.Disabled
	candidate.Preferences = acc.Preferences
	candidate.MustChangePassword = acc.MustChangePassword
	if err := validateAccountFields(&candidate); err != nil {
		return Account{}, err
	}
	if cur.IsActiveSystemAdmin() && !candidate.IsActiveSystemAdmin() {
		if a.activeSystemAdminsLocked() <= 1 {
			return Account{}, fmt.Errorf("cannot remove the last active system administrator")
		}
	}
	now := a.nowStr()
	candidate.UpdatedAt = now
	normalizeAccount(&candidate)
	*cur = candidate
	if err := a.saveLocked(); err != nil {
		return Account{}, err
	}
	return candidate, nil
}

// Delete removes an account, protecting the last active system administrator.
func (a *Accounts) Delete(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.accounts[id]
	if cur == nil {
		return fmt.Errorf("account not found")
	}
	if cur.IsActiveSystemAdmin() && a.activeSystemAdminsLocked() <= 1 {
		return fmt.Errorf("cannot remove the last active system administrator")
	}
	delete(a.accounts, id)
	delete(a.byUser, cur.Username)
	return a.saveLocked()
}

// Get returns a copy of an account by ID.
func (a *Accounts) Get(id string) (Account, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[id]
	if acc == nil {
		return Account{}, false
	}
	return *acc, true
}

// GetByUsername returns a copy of an account by username.
func (a *Accounts) GetByUsername(username string) (Account, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.byUser[username]
	if !ok {
		return Account{}, false
	}
	acc := a.accounts[id]
	if acc == nil {
		return Account{}, false
	}
	return *acc, true
}

// List returns copies of all accounts sorted by username.
func (a *Accounts) List() []Account {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Account, 0, len(a.accounts))
	for _, acc := range a.accounts {
		out = append(out, *acc)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Username < out[j-1].Username; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// Count returns the number of accounts.
func (a *Accounts) Count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.accounts)
}

// ActiveSystemAdminCount returns the number of enabled, activated system
// administrators.
func (a *Accounts) ActiveSystemAdminCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.activeSystemAdminsLocked()
}

func (a *Accounts) activeSystemAdminsLocked() int {
	n := 0
	for _, acc := range a.accounts {
		if acc.IsActiveSystemAdmin() {
			n++
		}
	}
	return n
}

// SetPassword sets a new password hash for an activated account.
func (a *Accounts) SetPassword(id, pw string) error {
	hash, err := HashPassword(pw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[id]
	if acc == nil {
		return fmt.Errorf("account not found")
	}
	acc.PasswordHash = hash
	acc.MustChangePassword = false
	acc.UpdatedAt = a.nowStr()
	return a.saveLocked()
}

// SetPasswordHash stores a precomputed verifier (used by activation/tests).
func (a *Accounts) SetPasswordHash(id, hash string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[id]
	if acc == nil {
		return fmt.Errorf("account not found")
	}
	acc.PasswordHash = hash
	acc.UpdatedAt = a.nowStr()
	return a.saveLocked()
}

// RecordLoginFailure increments failed attempts and locks on threshold.
func (a *Accounts) RecordLoginFailure(id string, maxAttempts int, lockDuration time.Duration, now time.Time) (Account, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[id]
	if acc == nil {
		return Account{}, fmt.Errorf("account not found")
	}
	acc.FailedAttempts++
	acc.UpdatedAt = now.UTC().Format(time.RFC3339)
	if maxAttempts > 0 && acc.FailedAttempts >= maxAttempts {
		acc.LockedUntil = now.Add(lockDuration).UTC().Format(time.RFC3339)
		acc.FailedAttempts = 0
	}
	if err := a.saveLocked(); err != nil {
		return Account{}, err
	}
	return *acc, nil
}

// RecordLoginSuccess clears failure counters and records last login time.
func (a *Accounts) RecordLoginSuccess(id string, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[id]
	if acc == nil {
		return fmt.Errorf("account not found")
	}
	acc.FailedAttempts = 0
	acc.LockedUntil = ""
	acc.LastLoginAt = now.UTC().Format(time.RFC3339)
	acc.UpdatedAt = acc.LastLoginAt
	return a.saveLocked()
}

// Unlock clears lockout state.
func (a *Accounts) Unlock(id string) (Account, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[id]
	if acc == nil {
		return Account{}, fmt.Errorf("account not found")
	}
	acc.FailedAttempts = 0
	acc.LockedUntil = ""
	acc.UpdatedAt = a.nowStr()
	if err := a.saveLocked(); err != nil {
		return Account{}, err
	}
	return *acc, nil
}

// IssueActivation creates a 15-minute single-use activation code for acc.
// Only the SHA-256 digest is stored; the raw code is returned once.
func (a *Accounts) IssueActivation(id string, now time.Time) (string, Account, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[id]
	if acc == nil {
		return "", Account{}, fmt.Errorf("account not found")
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", Account{}, err
	}
	raw := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(raw))
	acc.ActivationHash = hex.EncodeToString(sum[:])
	acc.ActivationExpiresAt = now.Add(ActivationTTL).UTC().Format(time.RFC3339)
	acc.PendingActivation = true
	acc.PasswordHash = ""
	acc.UpdatedAt = now.UTC().Format(time.RFC3339)
	if err := a.saveLocked(); err != nil {
		return "", Account{}, err
	}
	return raw, *acc, nil
}

// Activate redeems a single-use activation code and sets the account's
// personal password.
func (a *Accounts) Activate(username, code, password string, now time.Time) (Account, error) {
	if err := ValidatePassword(password); err != nil {
		return Account{}, err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return Account{}, err
	}
	sum := sha256.Sum256([]byte(code))
	codeHash := hex.EncodeToString(sum[:])
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.byUser[username]
	if !ok {
		// Perform comparable work? Keep generic error.
		return Account{}, fmt.Errorf("invalid activation code")
	}
	acc := a.accounts[id]
	if acc == nil || !acc.PendingActivation || acc.ActivationHash == "" || acc.Disabled {
		return Account{}, fmt.Errorf("invalid activation code")
	}
	if subtle.ConstantTimeCompare([]byte(acc.ActivationHash), []byte(codeHash)) != 1 {
		return Account{}, fmt.Errorf("invalid activation code")
	}
	exp, err := time.Parse(time.RFC3339, acc.ActivationExpiresAt)
	if err != nil || !now.Before(exp) {
		acc.ActivationHash = ""
		acc.ActivationExpiresAt = ""
		_ = a.saveLocked()
		return Account{}, fmt.Errorf("activation code expired")
	}
	acc.PasswordHash = hash
	acc.ActivationHash = ""
	acc.ActivationExpiresAt = ""
	acc.PendingActivation = false
	acc.MustChangePassword = false
	acc.UpdatedAt = now.UTC().Format(time.RFC3339)
	if err := a.saveLocked(); err != nil {
		return Account{}, err
	}
	return *acc, nil
}

// SavePreferences persists per-account display preferences.
func (a *Accounts) SavePreferences(id string, prefs Preferences) (Account, error) {
	if err := validatePreferences(&prefs); err != nil {
		return Account{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[id]
	if acc == nil {
		return Account{}, fmt.Errorf("account not found")
	}
	normalizeAccount(&Account{Preferences: prefs})
	acc.Preferences = prefs
	acc.UpdatedAt = a.nowStr()
	if err := a.saveLocked(); err != nil {
		return Account{}, err
	}
	return *acc, nil
}

func validatePreferences(p *Preferences) error {
	if p.Timezone == "" {
		p.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(p.Timezone); err != nil {
		return fmt.Errorf("invalid timezone %q", p.Timezone)
	}
	if p.Theme == "" {
		p.Theme = "system"
	}
	if p.Theme != "system" && p.Theme != "light" && p.Theme != "dark" {
		return fmt.Errorf("theme must be system, light or dark")
	}
	if p.DefaultPage == "" {
		p.DefaultPage = "/overview"
	}
	if !validDefaultPages[p.DefaultPage] {
		return fmt.Errorf("invalid defaultPage")
	}
	if len(p.Columns) > 64 {
		return fmt.Errorf("too many saved column views")
	}
	for i := range p.Columns {
		if len(p.Columns[i].View) > 64 || len(p.Columns[i].Columns) > 64 || len(p.Columns[i].Widths) > 64 {
			return fmt.Errorf("column preference %d too large", i)
		}
		for j, w := range p.Columns[i].Widths {
			if w < 40 || w > 1200 {
				return fmt.Errorf("column preference %d width[%d] out of range", i, j)
			}
		}
	}
	if len(p.Notifications) > 16 {
		return fmt.Errorf("too many notification channels")
	}
	for _, ch := range p.Notifications {
		if len(ch) > 32 {
			return fmt.Errorf("notification channel id too long")
		}
	}
	return nil
}

// InitFirstAdmin creates the first system administrator with no default
// password. It fails if any account already exists.
func InitFirstAdmin(accounts *Accounts, username, displayName, password string) (Account, error) {
	if accounts.Count() > 0 {
		return Account{}, fmt.Errorf("management accounts already initialised")
	}
	if err := ValidatePassword(password); err != nil {
		return Account{}, err
	}
	acc := Account{
		Username: username, DisplayName: displayName, Role: "system_admin",
		Groups: []string{},
	}
	if acc.DisplayName == "" {
		acc.DisplayName = username
	}
	return accounts.Create(acc, password)
}

// parseIP parses a client address for audit/session display.
func parseIP(s string) string {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}
