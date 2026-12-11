package audit

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
)

// panickyAuditRepo panics on its first batch and stores every later one.
type panickyAuditRepo struct {
	mu       sync.Mutex
	panicked bool
	inserted []*model.AuditEntry
}

func (p *panickyAuditRepo) InsertBatch(_ context.Context, entries []*model.AuditEntry) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.panicked {
		p.panicked = true
		var m map[string]int
		m["x"] = 1 //nolint:staticcheck // SA5000 is the point: the nil-map write is the panic under test
	}
	p.inserted = append(p.inserted, entries...)
	return nil
}

func (p *panickyAuditRepo) Insert(ctx context.Context, e *model.AuditEntry) error {
	return p.InsertBatch(ctx, []*model.AuditEntry{e})
}

func (p *panickyAuditRepo) Query(context.Context, repository.AuditFilter) ([]*model.AuditEntry, error) {
	return nil, nil
}
func (p *panickyAuditRepo) CountByUser(context.Context, string) (int, error) { return 0, nil }
func (p *panickyAuditRepo) Cleanup(context.Context, time.Time) (int64, error) {
	return 0, nil
}

func (p *panickyAuditRepo) CleanupLocked(context.Context, time.Time) (int64, bool, error) {
	return 0, true, nil
}

func (p *panickyAuditRepo) types() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.inserted))
	for _, e := range p.inserted {
		out = append(out, e.EventType)
	}
	return out
}

// A panic under the flush loop ended the process.
//
// batchLoop runs on a goroutine nothing recovers, and it is the only thing that
// drains the buffer. A panic anywhere beneath Flush -- the repository, the
// driver, the JSON encoding of one entry's metadata -- took the process down
// and every buffered entry with it. Before the fix this test does not fail an
// assertion: the test binary exits on the panic, which is the defect.
func TestBatchLoopSurvivesAPanicInTheStore(t *testing.T) {
	repo := &panickyAuditRepo{}
	l := NewLoggerWithBufferSize(repo, 10*time.Millisecond, 100)
	t.Cleanup(func() { _ = l.Close(context.Background()) })

	if err := l.Log(context.Background(), TokenRefresh, "", "", "203.0.113.1", "curl", "", "", nil); err != nil {
		t.Fatalf("Log: %v", err)
	}
	// Wait for the tick that panics.
	deadline := time.Now().Add(5 * time.Second)
	for l.DroppedTotal() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the panicking flush was never counted as a loss")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// The loop has to still be there for what is logged afterwards.
	if err := l.Log(context.Background(), LoginSuccess, "", "", "203.0.113.1", "curl", "", "", nil); err != nil {
		t.Fatalf("Log after the panic: %v", err)
	}
	for {
		got := repo.types()
		if len(got) == 1 && got[0] == LoginSuccess {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the flush loop did not survive the panic; store holds %v", got)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := l.DroppedTotal(); got != 1 {
		t.Errorf("DroppedTotal = %d, want 1: the entry the panicking flush was holding", got)
	}
}
