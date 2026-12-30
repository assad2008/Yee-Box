package policy

import (
	"strings"
	"testing"
	"time"
)

func TestSQLitePolicyRollback(t *testing.T) {
	host := testHostConfig(t)
	dir := t.TempDir()
	p := FromHost(host)
	st, err := Init(dir, host, p)
	if err != nil {
		t.Fatal(err)
	}
	old := st.Current()
	next := old.Clone()
	hash := old.Devices[0].TokenSlots[0].Hash
	next.Devices[0].TokenSlots[0].Hash = strings.Repeat("c", 64)
	if _, err = st.db.Exec("CREATE TRIGGER fail_head BEFORE UPDATE ON policy_head BEGIN SELECT RAISE(ABORT,'test failure'); END"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = st.ApplyChange(next, time.Now(), "test"); err == nil {
		t.Fatal("expected rollback")
	}
	check, err := Open(dir, host)
	if err != nil {
		t.Fatal(err)
	}
	if check.Version() != 1 || len(check.Versions()) != 1 || check.IsHashRevoked(hash) {
		t.Fatal("partial commit")
	}
	if _, err = st.db.Exec("DROP TRIGGER fail_head"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = st.ApplyChange(next, time.Now(), "test"); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, host)
	if err != nil || !reopened.IsHashRevoked(hash) {
		t.Fatal("revocation not durable", err)
	}
	if _, _, err = reopened.Apply(old, time.Now()); err == nil {
		t.Fatal("revoked credential restored")
	}
}
