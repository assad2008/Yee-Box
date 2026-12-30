// Package audit implements the append-only management audit trail. Entries
// never contain passwords, tokens, digests, private keys, cookies, CSRF values
// or request bodies. Every append is fsynced; if persistence fails the log is
// marked degraded so the admin layer refuses new manual configuration writes.
package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const recentCap = 5000

// Diff is one sanitised field-level change record.
type Diff struct {
	Field  string `json:"field"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Entry is one audit record.
type Entry struct {
	Seq           uint64   `json:"seq"`
	ID            string   `json:"id"`
	At            string   `json:"at"`
	Actor         string   `json:"actor"`
	Role          string   `json:"role,omitempty"`
	Action        string   `json:"action"`
	Scope         string   `json:"scope,omitempty"`
	Target        string   `json:"target,omitempty"`
	ObjectIDs     []string `json:"objectIds,omitempty"`
	RequestID     string   `json:"requestId,omitempty"`
	OperationID   string   `json:"operationId,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	BeforeVersion int      `json:"beforeVersion,omitempty"`
	AfterVersion  int      `json:"afterVersion,omitempty"`
	Diff          []Diff   `json:"diff,omitempty"`
	Result        string   `json:"result"`
	TargetCount   int      `json:"targetCount,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// Filter selects audit entries.
type Filter struct {
	From   time.Time
	To     time.Time
	Actor  string
	Action string
	Scope  string
	Target string
	Result string
	Text   string
	Limit  int
	Offset int
}

// Log is the append-only audit log.
type Log struct {
	mu       sync.Mutex
	dir      string
	seq      uint64
	day      string
	file     *os.File
	recent   []Entry
	degraded bool
	lastErr  string
	now      func() time.Time
	// failNext is a test hook; when >0 appends fail without writing.
	failNext int
}

// Open opens or creates the audit directory and loads recent entries.
func Open(dir string) (*Log, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("audit: empty directory")
	}
	auditDir := filepath.Join(dir, "history", "audit")
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		return nil, err
	}
	l := &Log{dir: auditDir, now: time.Now}
	l.loadRecent()
	return l, nil
}

func (l *Log) auditDir() string { return l.dir }

func (l *Log) filePath(day string) string {
	return filepath.Join(l.dir, "audit-"+day+".jsonl")
}

func (l *Log) openDayLocked(now time.Time) error {
	day := now.UTC().Format("20060102")
	if l.file != nil && l.day == day {
		return nil
	}
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}
	f, err := os.OpenFile(l.filePath(day), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	l.file = f
	l.day = day
	return nil
}

func (l *Log) loadRecent() {
	files, err := filepath.Glob(filepath.Join(l.dir, "audit-*.jsonl"))
	if err != nil || len(files) == 0 {
		return
	}
	sort.Strings(files)
	var all []Entry
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var e Entry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				continue
			}
			all = append(all, e)
			if e.Seq > l.seq {
				l.seq = e.Seq
			}
		}
		_ = f.Close()
	}
	if len(all) > recentCap {
		all = all[len(all)-recentCap:]
	}
	l.recent = all
}

// Close flushes and closes the open file.
func (l *Log) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}
}

// Degraded reports whether the last persistence attempt failed.
func (l *Log) Degraded() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.degraded
}

// LastError returns the last persistence error message.
func (l *Log) LastError() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastErr
}

// FailNextForTest forces the next n appends to fail (test hook).
func (l *Log) FailNextForTest(n int) {
	l.mu.Lock()
	l.failNext = n
	l.mu.Unlock()
}

// Append adds an entry, assigns sequence/time/id fields and fsyncs the file.
func (l *Log) Append(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().UTC()
	if e.At == "" {
		e.At = now.Format(time.RFC3339Nano)
	}
	l.seq++
	e.Seq = l.seq
	if e.ID == "" {
		e.ID = fmt.Sprintf("aud_%d_%d", now.Unix(), e.Seq)
	}
	if e.Result == "" {
		e.Result = "success"
	}
	if l.failNext > 0 {
		l.failNext--
		l.degraded = true
		l.lastErr = "simulated audit persistence failure"
		return e, fmt.Errorf("%s", l.lastErr)
	}
	if err := l.openDayLocked(now); err != nil {
		l.degraded = true
		l.lastErr = err.Error()
		return e, err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	if _, err := l.file.Write(append(raw, '\n')); err != nil {
		l.degraded = true
		l.lastErr = err.Error()
		return e, err
	}
	if err := l.file.Sync(); err != nil {
		l.degraded = true
		l.lastErr = err.Error()
		return e, err
	}
	l.degraded = false
	l.lastErr = ""
	l.recent = append(l.recent, e)
	if len(l.recent) > recentCap {
		l.recent = append([]Entry(nil), l.recent[len(l.recent)-recentCap:]...)
	}
	return e, nil
}

func matchFilter(e Entry, f Filter) bool {
	if !f.From.IsZero() {
		t, err := time.Parse(time.RFC3339Nano, e.At)
		if err != nil || t.Before(f.From) {
			return false
		}
	}
	if !f.To.IsZero() {
		t, err := time.Parse(time.RFC3339Nano, e.At)
		if err != nil || t.After(f.To) {
			return false
		}
	}
	if f.Actor != "" && e.Actor != f.Actor {
		return false
	}
	if f.Action != "" && e.Action != f.Action {
		return false
	}
	if f.Scope != "" && e.Scope != f.Scope {
		return false
	}
	if f.Target != "" && e.Target != f.Target {
		return false
	}
	if f.Result != "" && e.Result != f.Result {
		return false
	}
	if f.Text != "" {
		hay := strings.ToLower(e.Actor + " " + e.Action + " " + e.Target + " " + e.Reason + " " + e.OperationID + " " + e.Error)
		if !strings.Contains(hay, strings.ToLower(f.Text)) {
			return false
		}
	}
	return true
}

// Query returns matching entries newest-first from the bounded recent cache.
func (l *Log) Query(f Filter) []Entry {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	if f.Limit > 1000 {
		f.Limit = 1000
	}
	l.mu.Lock()
	recent := append([]Entry(nil), l.recent...)
	l.mu.Unlock()
	out := make([]Entry, 0)
	for i := len(recent) - 1; i >= 0; i-- {
		if matchFilter(recent[i], f) {
			out = append(out, recent[i])
		}
	}
	if f.Offset >= len(out) {
		return []Entry{}
	}
	out = out[f.Offset:]
	if len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out
}

// All returns all matching persisted entries newest-first (for exports).
func (l *Log) All(f Filter) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	var all []Entry
	files, err := filepath.Glob(filepath.Join(l.dir, "audit-*.jsonl"))
	if err != nil {
		return []Entry{}
	}
	sort.Strings(files)
	for _, path := range files {
		fh, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for sc.Scan() {
			var e Entry
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				continue
			}
			if matchFilter(e, f) {
				all = append(all, e)
			}
		}
		_ = fh.Close()
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Seq > all[j].Seq })
	if f.Limit > 0 && len(all) > f.Limit {
		all = all[:f.Limit]
	}
	return all
}
