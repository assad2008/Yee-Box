package policy

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"yeebox/server/internal/protocol"
	"yeebox/server/internal/storage"
)

var (
	ErrDomainInUse     = errors.New("domain label is already in use")
	ErrDomainInvalid   = errors.New("invalid subdomain label")
	ErrDomainAllocFail = errors.New("could not allocate a domain label")
	ErrBindingConflict = errors.New("device is already bound to another hardware id")
	ErrDeviceIDInUse   = errors.New("device id is already bound to another device")
	ErrAuthRevoked     = errors.New("device authorization changed or revoked")
)

// Binding is the persistent mapping between a policy device (internal id) and
// the 16-character device id reported by ESP32 firmware.
type Binding struct {
	InternalID     string `json:"internalId"`
	DeviceID       string `json:"deviceId"`
	BoundAt        string `json:"boundAt"`
	LastReportedAt string `json:"lastReportedAt,omitempty"`
}

// DomainRule is one persisted subdomain label ownership record.
type DomainRule struct {
	Label      string `json:"label"`
	InternalID string `json:"internalId"`
	RuleID     string `json:"ruleId"`
	IsCurrent  bool   `json:"isCurrent"`
	Paused     bool   `json:"paused"`
	CreatedAt  string `json:"createdAt"`
}

const domainLabelAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

func randomDomainLabel(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i := range b {
		out[i] = domainLabelAlphabet[int(b[i])&31]
	}
	return string(out), nil
}

// NormalizeDomainInput normalizes and validates a user supplied subdomain label.
func NormalizeDomainInput(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil
	}
	if !protocol.ValidSubdomainLabel(s) {
		return "", ErrDomainInvalid
	}
	return s, nil
}

// BindDeviceAuthorized serializes first-time binding with policy changes by
// holding s.mu.RLock while re-checking the live policy (enabled, domain mode,
// expiry, and token hash) and writing the binding transactionally.
func (s *Store) BindDeviceAuthorized(internalID, deviceID, tokenHash string, now time.Time) error {
	if s.ephemeral || s.db == nil {
		return ErrReadOnly
	}
	if internalID == "" || !protocol.ValidDomainDeviceID(deviceID) {
		return ErrDomainInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.current == nil {
		return ErrAuthRevoked
	}
	var dev *Device
	for i := range s.current.Devices {
		if s.current.Devices[i].InternalID == internalID {
			dev = &s.current.Devices[i]
			break
		}
	}
	if dev == nil || !dev.IsDomain() || !dev.Enabled {
		return ErrAuthRevoked
	}
	if dev.ExpiresAt != "" {
		if exp, err := ParseTime(dev.ExpiresAt); err == nil && !exp.IsZero() && !now.Before(exp) {
			return ErrAuthRevoked
		}
	}
	if tokenHash != "" {
		matched := false
		for _, slot := range dev.TokenSlots {
			if slot.Hash == tokenHash {
				matched = true
				break
			}
		}
		if !matched {
			return ErrAuthRevoked
		}
	}
	return s.bindDeviceTx(internalID, deviceID, now)
}

func (s *Store) bindDeviceTx(internalID, deviceID string, now time.Time) error {
	ts := now.UTC().Format(time.RFC3339)
	return storage.Write(s.db, func(tx *sql.Tx) error {
		var boundDevice string
		err := tx.QueryRow("SELECT device_id FROM device_bindings WHERE internal_id=?", internalID).Scan(&boundDevice)
		if err == nil {
			if boundDevice == deviceID {
				// Idempotent retry: refresh last_reported_at only.
				_, e := tx.Exec("UPDATE device_bindings SET last_reported_at=? WHERE internal_id=?", ts, internalID)
				return e
			}
			return fmt.Errorf("%w: internal %s already bound to %s", ErrBindingConflict, internalID, boundDevice)
		}
		if err != sql.ErrNoRows {
			return err
		}
		var otherInternal string
		err = tx.QueryRow("SELECT internal_id FROM device_bindings WHERE device_id=?", deviceID).Scan(&otherInternal)
		if err == nil {
			return fmt.Errorf("%w: %s is bound to another device", ErrDeviceIDInUse, deviceID)
		}
		if err != sql.ErrNoRows {
			return err
		}
		_, err = tx.Exec("INSERT INTO device_bindings(internal_id,device_id,bound_at,last_reported_at) VALUES(?,?,?,?)",
			internalID, deviceID, ts, ts)
		return err
	})
}

// BindDevice atomically binds internalID to the reported deviceId. Rebinding
// the same pair is idempotent; conflicts are rejected without overwriting.
func (s *Store) BindDevice(internalID, deviceID string, now time.Time) error {
	if s.ephemeral || s.db == nil {
		return ErrReadOnly
	}
	if internalID == "" || !protocol.ValidDomainDeviceID(deviceID) {
		return ErrDomainInvalid
	}
	return s.bindDeviceTx(internalID, deviceID, now)
}

// BindingByInternal returns the binding for a policy device.
func (s *Store) BindingByInternal(internalID string) (Binding, bool, error) {
	if s.db == nil {
		return Binding{}, false, nil
	}
	var b Binding
	var last sql.NullString
	err := s.db.QueryRow("SELECT internal_id,device_id,bound_at,last_reported_at FROM device_bindings WHERE internal_id=?", internalID).
		Scan(&b.InternalID, &b.DeviceID, &b.BoundAt, &last)
	if err == sql.ErrNoRows {
		return Binding{}, false, nil
	}
	if err != nil {
		return Binding{}, false, err
	}
	if last.Valid {
		b.LastReportedAt = last.String
	}
	return b, true, nil
}

// BindingByDeviceID returns the binding for a reported hardware device id.
func (s *Store) BindingByDeviceID(deviceID string) (Binding, bool, error) {
	if s.db == nil {
		return Binding{}, false, nil
	}
	var b Binding
	var last sql.NullString
	err := s.db.QueryRow("SELECT internal_id,device_id,bound_at,last_reported_at FROM device_bindings WHERE device_id=?", deviceID).
		Scan(&b.InternalID, &b.DeviceID, &b.BoundAt, &last)
	if err == sql.ErrNoRows {
		return Binding{}, false, nil
	}
	if err != nil {
		return Binding{}, false, err
	}
	if last.Valid {
		b.LastReportedAt = last.String
	}
	return b, true, nil
}

// AllBindings returns all persistent device bindings keyed by internal id.
func (s *Store) AllBindings() (map[string]Binding, error) {
	out := map[string]Binding{}
	if s.db == nil {
		return out, nil
	}
	rows, err := s.db.Query("SELECT internal_id,device_id,bound_at,last_reported_at FROM device_bindings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b Binding
		var last sql.NullString
		if err := rows.Scan(&b.InternalID, &b.DeviceID, &b.BoundAt, &last); err != nil {
			return nil, err
		}
		if last.Valid {
			b.LastReportedAt = last.String
		}
		out[b.InternalID] = b
	}
	return out, rows.Err()
}

// UnbindDevice removes only the hardware id mapping for internalID; existing
// current domain labels remain attached so a replacement board reclaims the
// same addresses.
func (s *Store) UnbindDevice(internalID string) error {
	if s.ephemeral || s.db == nil {
		return ErrReadOnly
	}
	return storage.Write(s.db, func(tx *sql.Tx) error {
		_, err := tx.Exec("DELETE FROM device_bindings WHERE internal_id=?", internalID)
		return err
	})
}

// ClearBinding removes the mapping for internalID and invalidates current
// domain mappings (used on retirement) while retaining label ownership rows so
// old addresses are never reassigned to other services.
func (s *Store) ClearBinding(internalID string) error {
	if s.ephemeral || s.db == nil {
		return ErrReadOnly
	}
	return storage.Write(s.db, func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM device_bindings WHERE internal_id=?", internalID); err != nil {
			return err
		}
		_, err := tx.Exec("UPDATE rule_domains SET is_current=0 WHERE internal_id=?", internalID)
		return err
	})
}

// UpdateLastReported persists the last valid heartbeat timestamp.
func (s *Store) UpdateLastReported(internalID string, at time.Time) error {
	if s.ephemeral || s.db == nil || internalID == "" {
		return nil
	}
	_, err := s.db.Exec("UPDATE device_bindings SET last_reported_at=? WHERE internal_id=?",
		at.UTC().Format(time.RFC3339), internalID)
	return err
}

// UpdateLastReportedBatch persists multiple heartbeat timestamps in one
// transaction.
func (s *Store) UpdateLastReportedBatch(updates map[string]time.Time) error {
	if s.ephemeral || s.db == nil || len(updates) == 0 {
		return nil
	}
	return storage.Write(s.db, func(tx *sql.Tx) error {
		for internalID, at := range updates {
			if _, err := tx.Exec("UPDATE device_bindings SET last_reported_at=? WHERE internal_id=?",
				at.UTC().Format(time.RFC3339), internalID); err != nil {
				return err
			}
		}
		return nil
	})
}

// ClaimDomain returns the current subdomain label for a rule, allocating one
// when requested is empty and the rule has no current label. Explicit labels
// are checked for ownership conflicts. Historical labels stay owned by the
// same rule and may be reclaimed only by that rule.
func (s *Store) ClaimDomain(internalID, ruleID, requested string, now time.Time) (string, error) {
	if s.ephemeral || s.db == nil {
		return "", ErrReadOnly
	}
	candidate, err := NormalizeDomainInput(requested)
	if err != nil {
		return "", err
	}
	ts := now.UTC().Format(time.RFC3339)
	var result string
	// Allocation may collide; retry a bounded number of times.
	attempts := 1
	if candidate == "" {
		attempts = 24
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		lastErr = storage.Write(s.db, func(tx *sql.Tx) error {
			var curLabel string
			var curPaused int
			curErr := tx.QueryRow("SELECT label,paused FROM rule_domains WHERE internal_id=? AND rule_id=? AND is_current=1",
				internalID, ruleID).Scan(&curLabel, &curPaused)
			hasCur := curErr == nil
			if curErr != nil && curErr != sql.ErrNoRows {
				return curErr
			}
			label := candidate
			if label == "" {
				if hasCur {
					result = curLabel
					return nil
				}
				gen, gerr := randomDomainLabel(12)
				if gerr != nil {
					return ErrDomainAllocFail
				}
				label = gen
				var exists int
				err := tx.QueryRow("SELECT 1 FROM rule_domains WHERE label=?", label).Scan(&exists)
				if err == nil {
					return ErrDomainInUse
				}
				if err != sql.ErrNoRows {
					return err
				}
				if _, err := tx.Exec("INSERT INTO rule_domains(label,internal_id,rule_id,is_current,paused,created_at) VALUES(?,?,?,1,0,?)",
					label, internalID, ruleID, ts); err != nil {
					return err
				}
				result = label
				return nil
			}
			if hasCur && curLabel == label {
				result = label
				return nil
			}
			var ownerInternal, ownerRule string
			ownerErr := tx.QueryRow("SELECT internal_id,rule_id FROM rule_domains WHERE label=?", label).
				Scan(&ownerInternal, &ownerRule)
			if ownerErr == nil {
				if ownerInternal != internalID || ownerRule != ruleID {
					return ErrDomainInUse
				}
			} else if ownerErr != sql.ErrNoRows {
				return ownerErr
			}
			paused := 0
			if hasCur {
				paused = curPaused
				if _, err := tx.Exec("UPDATE rule_domains SET is_current=0 WHERE internal_id=? AND rule_id=? AND is_current=1",
					internalID, ruleID); err != nil {
					return err
				}
			}
			if ownerErr == nil {
				if _, err := tx.Exec("UPDATE rule_domains SET is_current=1,paused=? WHERE label=?", paused, label); err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec("INSERT INTO rule_domains(label,internal_id,rule_id,is_current,paused,created_at) VALUES(?,?,?,1,?,?)",
					label, internalID, ruleID, paused, ts); err != nil {
					return err
				}
			}
			result = label
			return nil
		})
		if lastErr == nil {
			return result, nil
		}
		if !errors.Is(lastErr, ErrDomainInUse) || candidate != "" {
			break
		}
	}
	if errors.Is(lastErr, ErrDomainInUse) && candidate == "" {
		return "", ErrDomainAllocFail
	}
	return "", lastErr
}

// CurrentDomain returns the current label record for a rule.
func (s *Store) CurrentDomain(internalID, ruleID string) (DomainRule, bool, error) {
	if s.db == nil {
		return DomainRule{}, false, nil
	}
	var d DomainRule
	var cur, paused int
	var created string
	err := s.db.QueryRow("SELECT label,internal_id,rule_id,is_current,paused,created_at FROM rule_domains WHERE internal_id=? AND rule_id=? AND is_current=1",
		internalID, ruleID).Scan(&d.Label, &d.InternalID, &d.RuleID, &cur, &paused, &created)
	if err == sql.ErrNoRows {
		return DomainRule{}, false, nil
	}
	if err != nil {
		return DomainRule{}, false, err
	}
	d.IsCurrent = cur == 1
	d.Paused = paused == 1
	d.CreatedAt = created
	return d, true, nil
}

// SetDomainPaused updates the administrator pause marker for a rule's current
// domain.
func (s *Store) SetDomainPaused(internalID, ruleID string, paused bool) error {
	if s.ephemeral || s.db == nil {
		return ErrReadOnly
	}
	v := 0
	if paused {
		v = 1
	}
	return storage.Write(s.db, func(tx *sql.Tx) error {
		r, err := tx.Exec("UPDATE rule_domains SET paused=? WHERE internal_id=? AND rule_id=? AND is_current=1",
			v, internalID, ruleID)
		if err != nil {
			return err
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
}

// DomainPaused reports whether the current domain rule is paused.
func (s *Store) DomainPaused(internalID, ruleID string) bool {
	if s.db == nil {
		return false
	}
	var paused int
	if err := s.db.QueryRow("SELECT paused FROM rule_domains WHERE internal_id=? AND rule_id=? AND is_current=1",
		internalID, ruleID).Scan(&paused); err != nil {
		return false
	}
	return paused == 1
}

// DomainsForInternal lists all label ownership rows for one device.
func (s *Store) DomainsForInternal(internalID string) ([]DomainRule, error) {
	if s.db == nil {
		return []DomainRule{}, nil
	}
	rows, err := s.db.Query("SELECT label,internal_id,rule_id,is_current,paused,created_at FROM rule_domains WHERE internal_id=? ORDER BY rule_id,is_current DESC,label",
		internalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DomainRule{}
	for rows.Next() {
		var d DomainRule
		var cur, paused int
		if err := rows.Scan(&d.Label, &d.InternalID, &d.RuleID, &cur, &paused, &d.CreatedAt); err != nil {
			return nil, err
		}
		d.IsCurrent = cur == 1
		d.Paused = paused == 1
		out = append(out, d)
	}
	return out, rows.Err()
}

// AllDomains returns all label rows.
func (s *Store) AllDomains() ([]DomainRule, error) {
	if s.db == nil {
		return []DomainRule{}, nil
	}
	rows, err := s.db.Query("SELECT label,internal_id,rule_id,is_current,paused,created_at FROM rule_domains ORDER BY label")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DomainRule{}
	for rows.Next() {
		var d DomainRule
		var cur, paused int
		if err := rows.Scan(&d.Label, &d.InternalID, &d.RuleID, &cur, &paused, &d.CreatedAt); err != nil {
			return nil, err
		}
		d.IsCurrent = cur == 1
		d.Paused = paused == 1
		out = append(out, d)
	}
	return out, rows.Err()
}

// DomainSuffix returns the fixed business domain suffix. Node.Domain is a
// display-only field and never alters rule publishing or Host matching.
func (s *Store) DomainSuffix() string {
	return DefaultDomainSuffix
}
