package policy

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"yeebox/server/internal/config"
	"yeebox/server/internal/storage"
)

const (
	MaxPolicyBytes = 4 << 20 // extended metadata limit, separate from 1 MiB native config
	MaxBackupsKeep = 512
)

var (
	ErrUninitialized = errors.New("managed SQLite policy does not exist; run db-init first")
	ErrReadOnly      = errors.New("policy store is read-only")
	validBackupID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
)

// RevokedHash is a permanently revoked device credential digest.
type RevokedHash struct {
	Hash      string `json:"hash"`
	DeviceID  string `json:"deviceId"`
	RevokedAt string `json:"revokedAt"`
	Reason    string `json:"reason,omitempty"`
}

// RetiredDevice records a retired device identity (internal stable id) so the
// same business id cannot inherit old authorizations, history or operations.
type RetiredDevice struct {
	InternalID string `json:"internalId"`
	DeviceID   string `json:"deviceId"`
	RetiredAt  string `json:"retiredAt"`
	Reason     string `json:"reason,omitempty"`
}

// RevokedRecord is the protected revocation ledger stored alongside the policy head.
type RevokedRecord struct {
	Hashes         []RevokedHash   `json:"hashes"`
	RetiredDevices []RetiredDevice `json:"retiredDevices"`
}

// VersionInfo describes one stored policy version.
type VersionInfo struct {
	Version   int    `json:"version"`
	UpdatedAt string `json:"updatedAt,omitempty"`
	Size      int64  `json:"size"`
	Current   bool   `json:"current"`
}

// BackupInfo describes one local backup file.
type BackupInfo struct {
	ID        string `json:"id"`
	Version   int    `json:"version"`
	CreatedAt string `json:"createdAt"`
	Size      int64  `json:"size"`
	Label     string `json:"label,omitempty"`
}

// Store owns the managed SQLite policy, history versions, backups and the
// revocation ledger.
type Store struct {
	outcomes  sync.Map
	db        *sql.DB
	mu        sync.RWMutex
	dir       string
	host      *config.Config
	current   *Policy
	raw       []byte
	revoked   RevokedRecord
	ephemeral bool
	now       func() time.Time
}

// Open requires a committed policy. Never restore a stale JSON file implicitly.
func Open(dir string, host *config.Config) (*Store, error) {
	if host == nil || dir == "" {
		return nil, errors.New("policy: missing host or stateDir")
	}
	if _, err := os.Stat(storage.Path(dir)); os.IsNotExist(err) {
		return nil, ErrUninitialized
	}
	db, err := storage.Open(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, dir: dir, host: host, now: time.Now}
	var raw, ledger []byte
	var version int
	err = db.QueryRow("SELECT version,body,ledger FROM policy_head JOIN policy_versions USING(version) WHERE id=1").Scan(&version, &raw, &ledger)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUninitialized
	}
	if err != nil {
		return nil, err
	}
	if err = unmarshalStrictLoose(ledger, &s.revoked); err != nil {
		return nil, err
	}
	p, err := ParsePolicy(raw, MaxPolicyBytes)
	if err != nil {
		return nil, fmt.Errorf("policy: current: %w", err)
	}
	if p.Version < 1 || p.Version != version {
		return nil, errors.New("policy: current version must be >= 1")
	}
	if err := p.Validate(host); err != nil {
		return nil, fmt.Errorf("policy: current invalid: %w", err)
	}
	if err := s.checkRevokedConflicts(p); err != nil {
		return nil, err
	}
	rows, err := db.Query("SELECT window,result FROM maintenance_results")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, state string
		if err = rows.Scan(&key, &state); err != nil {
			return nil, err
		}
		s.outcomes.Store(key, state)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	s.current = p
	s.raw = append([]byte(nil), raw...)
	return s, nil
}

// NewMemory builds a read-only in-memory store from the host's embedded
// devices. It is used for readOnly management of legacy configurations.
func NewMemory(host *config.Config) (*Store, error) {
	if host == nil {
		return nil, errors.New("policy: nil host config")
	}
	p := FromHost(host)
	if len(p.Devices) == 0 {
		p = NewInitial(host)
	}
	p.Version = 1
	p.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := p.Validate(host); err != nil {
		return nil, err
	}
	raw, _ := marshalPolicy(p)
	s := &Store{
		host: host, current: p, raw: raw, ephemeral: true, now: time.Now,
		revoked: RevokedRecord{Hashes: []RevokedHash{}, RetiredDevices: []RetiredDevice{}},
	}
	return s, nil
}

// Init creates the first version, refusing to overwrite an existing policy.
func Init(dir string, host *config.Config, p *Policy) (*Store, error) {
	if dir == "" || host == nil || p == nil {
		return nil, errors.New("invalid initialization inputs")
	}
	cand := p.Clone()
	if cand.Version < 1 {
		cand.Version = 1
	}
	if cand.UpdatedAt == "" {
		cand.UpdatedAt = FormatTime(time.Now())
	}
	normalizeSlices(cand)
	if err := cand.Validate(host); err != nil {
		return nil, err
	}
	raw, err := marshalPolicy(cand)
	if err != nil {
		return nil, err
	}
	l, err := marshalIndent(RevokedRecord{})
	if err != nil {
		return nil, err
	}
	db, err := storage.Open(dir)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	err = storage.Write(db, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow("SELECT count(*) FROM policy_head").Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			return errors.New("SQLite policy already exists")
		}
		if _, err := tx.Exec("INSERT INTO policy_versions VALUES(?,?,?)", cand.Version, cand.UpdatedAt, raw); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO policy_head VALUES(1,?,?)", cand.Version, l); err != nil {
			return err
		}

		return nil
	})
	if err != nil {
		return nil, err
	}
	return Open(dir, host)
}

// Dir returns the state directory.
func (s *Store) Dir() string { return s.dir }

// Host returns the host config used for compilation.
func (s *Store) Host() *config.Config { return s.host }

// Ephemeral reports whether the store is a read-only in-memory view.
func (s *Store) Ephemeral() bool { return s.ephemeral }

// Current returns a deep copy of the active policy.
func (s *Store) Current() *Policy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current.Clone()
}

// Version returns the active policy version.
func (s *Store) Version() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current.Version
}

// ETag returns the HTTP ETag for the active policy version.
func (s *Store) ETag() string { return fmt.Sprintf(`"policy-%d"`, s.Version()) }

// CurrentRaw returns the canonical JSON of the active policy.
func (s *Store) CurrentRaw() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]byte(nil), s.raw...)
}

// Engine returns an immutable admission engine for the active policy.
func (s *Store) Engine() *Engine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e := NewEngine(s.current)
	e.outcomes = &s.outcomes
	return e
}

// Effective compiles the active policy at now into the native relay config.
func (s *Store) Effective(now time.Time) (*config.Config, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current.CompileAt(s.host, now)
}

// Apply validates, compiles and atomically persists candidate as version+1.
func (s *Store) Apply(candidate *Policy, now time.Time) (*Policy, *config.Config, error) {
	return s.ApplyChange(candidate, now, "")
}
func (s *Store) ApplyChange(candidate *Policy, now time.Time, reason string) (*Policy, *config.Config, error) {
	return s.ApplyChangeWithUnbind(candidate, now, reason, nil)
}

// ApplyChangeWithUnbind atomically persists candidate as version+1 together
// with binding cleanup for retired devices and any explicitly unbound
// internal device IDs.
func (s *Store) ApplyChangeWithUnbind(candidate *Policy, now time.Time, reason string, unbindInternalIDs []string) (*Policy, *config.Config, error) {
	if s.ephemeral {
		return nil, nil, ErrReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cand := candidate.Clone()
	if cand == nil {
		return nil, nil, errors.New("policy: nil candidate")
	}
	cand.Version = s.current.Version + 1
	cand.UpdatedAt = now.UTC().Format(time.RFC3339)
	normalizeSlices(cand)
	if err := cand.Validate(s.host); err != nil {
		return nil, nil, err
	}
	if err := s.checkRevokedConflicts(cand); err != nil {
		return nil, nil, err
	}
	eff, err := cand.CompileAt(s.host, now)
	if err != nil {
		return nil, nil, err
	}
	raw, err := marshalPolicy(cand)
	if err != nil {
		return nil, nil, err
	}
	// Credential removal and retirement are part of the same transaction, including restores.
	ledger := s.revoked
	retiredInternalIDs := []string{}
	for _, old := range s.current.Devices {
		next := cand.DeviceByID(old.ID)
		retired := next == nil || next.InternalID != old.InternalID
		if retired {
			ledger.RetiredDevices = append(ledger.RetiredDevices, RetiredDevice{old.InternalID, old.ID, FormatTime(now), reason})
			if old.InternalID != "" {
				retiredInternalIDs = append(retiredInternalIDs, old.InternalID)
			}
		}
		for _, slot := range old.TokenSlots {
			keep := false
			if !retired {
				for _, sl := range next.TokenSlots {
					if sl.Hash == slot.Hash {
						keep = true
					}
				}
			}
			for _, rev := range ledger.Hashes {
				if rev.Hash == slot.Hash {
					keep = true
				}
			}
			if !keep {
				ledger.Hashes = append(ledger.Hashes, RevokedHash{slot.Hash, old.ID, FormatTime(now), reason})
			}
		}
	}
	if err := (&Store{revoked: ledger}).checkRevokedConflicts(cand); err != nil {
		return nil, nil, err
	}
	l, err := marshalIndent(ledger)
	if err != nil {
		return nil, nil, err
	}
	keep := cand.Node.Retention.PolicyVersions
	if keep < 1 {
		keep = 30
	}
	err = storage.Write(s.db, func(tx *sql.Tx) error {
		if _, e := tx.Exec("INSERT INTO policy_versions VALUES(?,?,?)", cand.Version, cand.UpdatedAt, raw); e != nil {
			return e
		}
		r, e := tx.Exec("UPDATE policy_head SET version=?,ledger=? WHERE id=1 AND version=?", cand.Version, l, s.current.Version)
		if e != nil {
			return e
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return errors.New("stale policy version")
		}
		if _, e := tx.Exec("DELETE FROM policy_versions WHERE version NOT IN (SELECT version FROM policy_versions ORDER BY version DESC LIMIT ?)", keep); e != nil {
			return e
		}
		for _, internalID := range retiredInternalIDs {
			if _, e := tx.Exec("DELETE FROM device_bindings WHERE internal_id=?", internalID); e != nil {
				return e
			}
			if _, e := tx.Exec("UPDATE rule_domains SET is_current=0 WHERE internal_id=?", internalID); e != nil {
				return e
			}
		}
		for _, internalID := range unbindInternalIDs {
			if internalID == "" {
				continue
			}
			if _, e := tx.Exec("DELETE FROM device_bindings WHERE internal_id=?", internalID); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	s.current = cand
	s.raw = raw
	s.revoked = ledger
	return cand.Clone(), eff, nil
}

// CompileWithHost validates the active policy against a candidate host config
// and compiles it without mutating the store.
func (s *Store) CompileWithHost(host *config.Config, now time.Time) (*config.Config, error) {
	if host == nil {
		return nil, errors.New("policy: nil host config")
	}
	s.mu.RLock()
	p := s.current.Clone()
	s.mu.RUnlock()
	if err := p.Validate(host); err != nil {
		return nil, err
	}
	return p.CompileAt(host, now)
}

// SetHost replaces the host config after CompileWithHost succeeded.
func (s *Store) SetHost(host *config.Config) {
	s.mu.Lock()
	s.host = host
	s.mu.Unlock()
}

// CompileCandidate validates feature-level policy and compiles it against the
// host without persisting or mutating the store.
func (s *Store) CompileCandidate(candidate *Policy, now time.Time) (*config.Config, error) {
	p := candidate.Clone()
	if p == nil {
		return nil, errors.New("policy: nil candidate")
	}
	normalizeSlices(p)
	if err := p.Validate(s.host); err != nil {
		return nil, err
	}
	if err := s.checkRevokedConflicts(p); err != nil {
		return nil, err
	}
	return p.CompileAt(s.host, now)
}

func marshalPolicy(p *Policy) ([]byte, error) {
	b, err := marshalIndent(p)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func (s *Store) Versions() []VersionInfo {
	out := []VersionInfo{}
	if s.ephemeral {
		return out
	}
	rows, err := s.db.Query("SELECT version,updated,length(body),version=(SELECT version FROM policy_head) FROM policy_versions ORDER BY version DESC")
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var v VersionInfo
		if rows.Scan(&v.Version, &v.UpdatedAt, &v.Size, &v.Current) == nil {
			out = append(out, v)
		}
	}
	return out
}

func (s *Store) LoadVersion(v int) (*Policy, error) {
	if s.ephemeral {
		return nil, ErrReadOnly
	}
	var raw []byte
	if err := s.db.QueryRow("SELECT body FROM policy_versions WHERE version=?", v).Scan(&raw); err != nil {
		return nil, err
	}
	p, err := ParsePolicy(raw, MaxPolicyBytes)
	if err != nil {
		return nil, err
	}
	if p.Version != v {
		return nil, fmt.Errorf("version file %d declares version %d", v, p.Version)
	}
	return p, nil
}

// CreateBackup writes a local backup copy of the active policy.
func (s *Store) CreateBackup(label string, now time.Time) (BackupInfo, error) {
	if s.ephemeral {
		return BackupInfo{}, ErrReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.current
	raw, err := marshalPolicy(p)
	if err != nil {
		return BackupInfo{}, err
	}
	dir := filepath.Join(s.dir, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return BackupInfo{}, err
	}
	clean := sanitizeLabel(label)
	id := fmt.Sprintf("bkp-v%d-%s", p.Version, now.UTC().Format("20060102T150405Z"))
	if clean != "" {
		id += "-" + clean
	}
	id += "-" + NewID("", 3)
	if !validBackupID.MatchString(id) {
		return BackupInfo{}, errors.New("invalid backup id")
	}
	path := filepath.Join(dir, id+".json")
	if err := atomicWriteFile(path, raw, 0o600); err != nil {
		return BackupInfo{}, err
	}
	info := BackupInfo{ID: id, Version: p.Version, CreatedAt: now.UTC().Format(time.RFC3339), Size: int64(len(raw)), Label: label}
	s.pruneBackupsLocked(p.Node.Retention.DailyBackups)
	return info, nil
}

func sanitizeLabel(label string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(label) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() > 24 {
		return b.String()[:24]
	}
	return b.String()
}

func (s *Store) pruneBackupsLocked(keep int) {
	if keep <= 0 {
		keep = 14
	}
	if keep > MaxBackupsKeep {
		keep = MaxBackupsKeep
	}
	list := s.listBackups()
	if len(list) <= keep {
		return
	}
	dir := filepath.Join(s.dir, "backups")
	// list sorted newest first: remove tail.
	for _, b := range list[keep:] {
		_ = os.Remove(filepath.Join(dir, b.ID+".json"))
	}
}

// ListBackups returns local backups newest first.
func (s *Store) ListBackups() []BackupInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listBackups()
}

func (s *Store) listBackups() []BackupInfo {
	dir := filepath.Join(s.dir, "backups")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []BackupInfo{}
	}
	out := []BackupInfo{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		if !validBackupID.MatchString(id) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		b := BackupInfo{ID: id, Size: info.Size(), CreatedAt: info.ModTime().UTC().Format(time.RFC3339)}
		if raw, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
			if p, err := ParsePolicy(raw, MaxPolicyBytes); err == nil {
				b.Version = p.Version
				if p.UpdatedAt != "" {
					b.CreatedAt = p.UpdatedAt
				}
			}
		}
		parts := strings.Split(id, "-")
		if len(parts) >= 3 && strings.HasPrefix(parts[1], "v") {
			if n, err := strconv.Atoi(strings.TrimPrefix(parts[1], "v")); err == nil {
				b.Version = n
			}
		}
		if len(parts) > 4 && parts[4] != "" {
			b.Label = parts[4]
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

// LoadBackup reads and validates one backup file.
func (s *Store) LoadBackup(id string) (*Policy, error) {
	if !validBackupID.MatchString(id) {
		return nil, errors.New("invalid backup id")
	}
	path := filepath.Join(s.dir, "backups", id+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePolicy(raw, MaxPolicyBytes)
}

// Revoked returns a copy of the revocation ledger.
func (s *Store) Revoked() RevokedRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := RevokedRecord{Hashes: append([]RevokedHash(nil), s.revoked.Hashes...), RetiredDevices: append([]RetiredDevice(nil), s.revoked.RetiredDevices...)}
	if out.Hashes == nil {
		out.Hashes = []RevokedHash{}
	}
	if out.RetiredDevices == nil {
		out.RetiredDevices = []RetiredDevice{}
	}
	return out
}

// IsHashRevoked reports whether a device credential digest is revoked.
func (s *Store) IsHashRevoked(hash string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, h := range s.revoked.Hashes {
		if h.Hash == hash {
			return true
		}
	}
	return false
}

// AddRevokedHash appends a digest to the protected revocation ledger.
func (s *Store) AddRevokedHash(hash, deviceID, reason string, now time.Time) error {
	if s.ephemeral {
		return ErrReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.revoked.Hashes {
		if h.Hash == hash {
			return nil
		}
	}
	s.revoked.Hashes = append(s.revoked.Hashes, RevokedHash{
		Hash: hash, DeviceID: deviceID, RevokedAt: now.UTC().Format(time.RFC3339), Reason: reason,
	})
	return s.saveRevokedLocked()
}

// RetireDevice records a retired internal device identity.
func (s *Store) RetireDevice(internalID, deviceID, reason string, now time.Time) error {
	if s.ephemeral {
		return ErrReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.revoked.RetiredDevices {
		if d.InternalID == internalID {
			return nil
		}
	}
	s.revoked.RetiredDevices = append(s.revoked.RetiredDevices, RetiredDevice{
		InternalID: internalID, DeviceID: deviceID, RetiredAt: now.UTC().Format(time.RFC3339), Reason: reason,
	})
	return s.saveRevokedLocked()
}

func (s *Store) checkRevokedConflicts(p *Policy) error {
	revoked := map[string]struct{}{}
	for _, h := range s.revoked.Hashes {
		revoked[h.Hash] = struct{}{}
	}
	retired := map[string]struct{}{}
	for _, d := range s.revoked.RetiredDevices {
		retired[d.InternalID] = struct{}{}
	}
	for i := range p.Devices {
		d := &p.Devices[i]
		if _, ok := retired[d.InternalID]; ok {
			return fmt.Errorf("devices[%d](%s): retired internal identity cannot be re-enabled", i, d.ID)
		}
		for j, slot := range d.TokenSlots {
			if _, ok := revoked[slot.Hash]; ok {
				return fmt.Errorf("devices[%d](%s).tokenSlots[%d]: credential digest is revoked and cannot be restored", i, d.ID, j)
			}
		}
	}
	return nil
}

func (s *Store) saveRevokedLocked() error {
	raw, err := marshalIndent(s.revoked)
	if err != nil {
		return err
	}
	r, err := s.db.Exec("UPDATE policy_head SET ledger=? WHERE version=?", raw, s.current.Version)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return errors.New("stale revocation ledger")
	}
	return nil
}

// CompleteWindow serializes the expiry decision with policy edits.
func (s *Store) CompleteWindow(w Maintenance, version int, result string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version != s.current.Version || s.ephemeral {
		return errors.New("maintenance policy changed")
	}
	key := w.key()
	if _, err := s.db.Exec("INSERT INTO maintenance_results VALUES(?,?)", key, result); err != nil {
		return err
	}
	s.outcomes.Store(key, result)
	return nil
}
func (s *Store) WindowResult(w Maintenance) string {
	v, _ := s.outcomes.Load(w.key())
	str, _ := v.(string)
	return str
}
