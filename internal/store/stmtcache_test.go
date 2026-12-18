package store

import (
	"fmt"
	"testing"
	"time"
)

// TestSQLiteBatchPreparesOncePerBatch: inside a batch each distinct SQL is
// prepared once and reused (a regression to one prepare per Exec makes the
// statement count grow with the writes), the statements go with the batch, and
// a statement that cannot be prepared reports its error like a plain Exec.
func TestSQLiteBatchPreparesOncePerBatch(t *testing.T) {
	s, _ := openBatchSQLite(t)
	s.maxAge = time.Hour
	write := func(i int) {
		id, err := s.UpsertHost(fmt.Sprintf("10.0.2.%d", i), fmt.Sprintf("aa:bb:cc:00:02:%02x", i), "eth0", time.Unix(int64(i), 0))
		noErr(t, err)
		noErr(t, s.AddDomainRel(id, "example.test", "queried"))
	}
	write(1)
	if s.q == nil || len(s.q.stmts) == 0 {
		t.Fatalf("no cached statements after the first writes")
	}
	first := len(s.q.stmts)
	for i := 2; i <= 30; i++ {
		write(i)
	}
	if got := len(s.q.stmts); got != first {
		t.Fatalf("cached statements grew from %d to %d over 30 writes; want each SQL prepared once per batch", first, got)
	}

	err := s.write(func(q execer) error {
		_, err := q.Exec(`INSERT INTO no_such_table VALUES(1)`)
		return err
	})
	if err == nil {
		t.Fatal("an unpreparable statement returned no error")
	}
	if s.tx != nil || s.q != nil {
		t.Fatal("a failed statement left the batch (and its statements) open")
	}
	if got := len(s.Hosts()); got != 30 {
		t.Fatalf("Hosts() = %d, want 30 after the batch committed", got)
	}
}
