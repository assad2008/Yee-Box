package policy

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"yeebox/server/internal/config"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/testutil"
)

func newDomainStoreForTest(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	cert, err := testutil.WriteSelfSignedCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"listen": "127.0.0.1:7443", "publicBind": "127.0.0.1",
		"certFile": cert.CertFile, "keyFile": cert.KeyFile,
		"reservedPorts": []any{22, 80, 443, 7443},
		"maxSessions":   8, "maxPending": 4, "maxQueued": 4, "queueTimeoutMs": 500,
		"devices": []any{},
	}
	raw, _ := json.Marshal(doc)
	host, err := config.ParseManaged(raw)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Init(dir, host, NewInitial(host))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestClaimDomainOwnershipAndPause(t *testing.T) {
	st := newDomainStoreForTest(t)
	now := time.Now()
	label, err := st.ClaimDomain("dev_a", "r1", "Office-Web", now)
	if err != nil || label != "office-web" {
		t.Fatalf("claim: %q %v", label, err)
	}
	again, err := st.ClaimDomain("dev_a", "r1", "", now)
	if err != nil || again != "office-web" {
		t.Fatalf("reuse current: %q %v", again, err)
	}
	auto, err := st.ClaimDomain("dev_a", "r2", "", now)
	if err != nil || !regexp.MustCompile(`^[a-z2-7]{12}$`).MatchString(auto) {
		t.Fatalf("auto label: %q %v", auto, err)
	}
	if _, err := st.ClaimDomain("dev_b", "r9", "office-web", now); !errors.Is(err, ErrDomainInUse) {
		t.Fatalf("expected in-use error, got %v", err)
	}
	if _, err := st.ClaimDomain("dev_a", "r9", "office-web", now); !errors.Is(err, ErrDomainInUse) {
		t.Fatalf("same device other rule must conflict, got %v", err)
	}
	if _, err := st.ClaimDomain("dev_a", "r1", "NAS", now); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if _, err := st.ClaimDomain("dev_b", "r9", "office-web", now); !errors.Is(err, ErrDomainInUse) {
		t.Fatalf("historical label must stay owned: %v", err)
	}
	// Original rule may reclaim its historical label.
	if got, err := st.ClaimDomain("dev_a", "r1", "office-web", now); err != nil || got != "office-web" {
		t.Fatalf("reclaim: %q %v", got, err)
	}
	// Pause flag is preserved across rename.
	if err := st.SetDomainPaused("dev_a", "r1", true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimDomain("dev_a", "r1", "nas", now); err != nil {
		t.Fatal(err)
	}
	if !st.DomainPaused("dev_a", "r1") {
		t.Fatal("pause flag lost on rename")
	}
	// Save / delete semantics: removing current mapping is not automatic; device retire clears current but keeps labels occupied.
	if err := st.ClearBinding("dev_a"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.CurrentDomain("dev_a", "r1"); err != nil || ok {
		t.Fatalf("current domain should be invalidated by retire, ok=%v err=%v", ok, err)
	}
	if _, err := st.ClaimDomain("dev_b", "r9", "nas", now); !errors.Is(err, ErrDomainInUse) {
		t.Fatalf("retired label must stay occupied: %v", err)
	}
}

func TestDomainLabelValidationAndConcurrentClaim(t *testing.T) {
	// Boundary and format checks shared with firmware validation.
	rep := func(ch byte, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = ch
		}
		return string(b)
	}
	for _, ok := range []string{"a", "0", "a-b", "a" + rep('b', 61) + "z"} {
		if got, err := NormalizeDomainInput(" \t" + ok + " "); err != nil || got != ok {
			t.Fatalf("valid label %q rejected: %q %v", ok, got, err)
		}
	}
	for _, bad := range []string{"-a", "a-", "a.b", "a_b", "https://a", "a/b", "a*b", "a" + rep('b', 62) + "z"} {
		if _, err := NormalizeDomainInput(bad); !errors.Is(err, ErrDomainInvalid) {
			t.Fatalf("invalid label %q err=%v", bad, err)
		}
	}
	if got, err := NormalizeDomainInput(" Office-Web "); err != nil || got != "office-web" {
		t.Fatalf("normalize case/space: %q %v", got, err)
	}

	st := newDomainStoreForTest(t)
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, 2)
	labels := make([]string, 2)
	for i, internal := range []string{"dev_a", "dev_b"} {
		wg.Add(1)
		go func(i int, internal string) {
			defer wg.Done()
			<-start
			labels[i], errs[i] = st.ClaimDomain(internal, "r1", "Same-Label", time.Now())
		}(i, internal)
	}
	close(start)
	wg.Wait()
	okCount, inUseCount := 0, 0
	for i := range errs {
		switch {
		case errs[i] == nil && labels[i] == "same-label":
			okCount++
		case errors.Is(errs[i], ErrDomainInUse):
			inUseCount++
		default:
			t.Fatalf("unexpected concurrent result label=%q err=%v", labels[i], errs[i])
		}
	}
	if okCount != 1 || inUseCount != 1 {
		t.Fatalf("concurrent claims ok=%d inUse=%d", okCount, inUseCount)
	}
}

func TestBindDeviceUniquenessAndReport(t *testing.T) {
	st := newDomainStoreForTest(t)
	now := time.Now()
	id1 := "a2b3c4d5e6f7g2h3"
	id2 := "b2c3d4e5f6g7h2i3"
	if err := st.BindDevice("dev_a", id1, now); err != nil {
		t.Fatal(err)
	}
	if err := st.BindDevice("dev_a", id1, now); err != nil {
		t.Fatalf("idempotent bind: %v", err)
	}
	if err := st.BindDevice("dev_a", id2, now); !errors.Is(err, ErrBindingConflict) {
		t.Fatalf("expected binding conflict, got %v", err)
	}
	if err := st.BindDevice("dev_b", id1, now); !errors.Is(err, ErrDeviceIDInUse) {
		t.Fatalf("expected device id in use, got %v", err)
	}
	if !protocol.ValidDomainDeviceID(id1) {
		t.Fatal("test id invalid")
	}
	later := now.Add(30 * time.Second)
	if err := st.UpdateLastReportedBatch(map[string]time.Time{"dev_a": later}); err != nil {
		t.Fatal(err)
	}
	b, ok, err := st.BindingByInternal("dev_a")
	if err != nil || !ok || b.LastReportedAt != later.UTC().Format(time.RFC3339) {
		t.Fatalf("binding report: %+v ok=%v err=%v", b, ok, err)
	}
}

func TestDomainSuffixFixedRegardlessOfNodeDisplayDomain(t *testing.T) {
	st := newDomainStoreForTest(t)
	cand := st.Current().Clone()
	cand.Node.Domain = "custom-display.example.org"
	if _, _, err := st.ApplyChange(cand, time.Now(), "change display domain"); err != nil {
		t.Fatal(err)
	}
	if got := st.DomainSuffix(); got != DefaultDomainSuffix {
		t.Fatalf("DomainSuffix() = %q, want %q", got, DefaultDomainSuffix)
	}
}

func TestBindDeviceAuthorizedAndAtomicUnbind(t *testing.T) {
	st := newDomainStoreForTest(t)
	now := time.Now()
	hash1 := strings.Repeat("a", 64)
	hash2 := strings.Repeat("b", 64)
	cand := st.Current().Clone()
	groupID := ""
	if len(cand.Groups) > 0 {
		groupID = cand.Groups[0].ID
	}
	cand.Devices = append(cand.Devices, Device{
		ID:          "dom-1",
		InternalID:  "int-dom-1",
		DisplayName: "dom-1",
		GroupID:     groupID,
		Mode:        DeviceModeDomain,
		Enabled:     true,
		MaxRules:    16,
		MaxSessions: 4,
		MaxPending:  2,
		MaxQueued:   4,
		TokenSlots:  []TokenSlot{{ID: "s1", Hash: hash1, Label: "issued", AddedAt: FormatTime(now)}},
	})
	if _, _, err := st.ApplyChange(cand, now, "add domain device"); err != nil {
		t.Fatal(err)
	}
	hw1 := "a2b3c4d5e6f7g2h3"
	hw2 := "c2d3e4f5g6h7i2j3"

	// Wrong token hash must be rejected without creating a binding row.
	if err := st.BindDeviceAuthorized("int-dom-1", hw1, hash2, now); !errors.Is(err, ErrAuthRevoked) {
		t.Fatalf("expected ErrAuthRevoked for stale hash, got %v", err)
	}
	if _, ok, _ := st.BindingByInternal("int-dom-1"); ok {
		t.Fatal("stale hash should not write binding")
	}

	// Valid hash binds cleanly.
	if err := st.BindDeviceAuthorized("int-dom-1", hw1, hash1, now); err != nil {
		t.Fatalf("valid bind failed: %v", err)
	}

	// Reissue + atomic unbind removes binding and rejects old token hash.
	cand2 := st.Current().Clone()
	cand2.DeviceByID("dom-1").TokenSlots = []TokenSlot{{ID: "s2", Hash: hash2, Label: "reissued", AddedAt: FormatTime(now)}}
	if _, _, err := st.ApplyChangeWithUnbind(cand2, now.Add(time.Second), "reissue and unbind", []string{"int-dom-1"}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.BindingByInternal("int-dom-1"); ok {
		t.Fatal("expected binding to be cleared atomically on unbind")
	}
	if err := st.BindDeviceAuthorized("int-dom-1", hw1, hash1, now.Add(2*time.Second)); !errors.Is(err, ErrAuthRevoked) {
		t.Fatalf("old token should be rejected after reissue, got %v", err)
	}
	if err := st.BindDeviceAuthorized("int-dom-1", hw2, hash2, now.Add(2*time.Second)); err != nil {
		t.Fatalf("new hardware with new token should bind: %v", err)
	}

	// Retiring removes the binding inside the same policy transaction.
	cand3 := st.Current().Clone()
	cand3.Devices = nil
	if _, _, err := st.ApplyChangeWithUnbind(cand3, now.Add(3*time.Second), "retire", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.BindingByInternal("int-dom-1"); ok {
		t.Fatal("expected binding to be cleared atomically on retire")
	}
}
