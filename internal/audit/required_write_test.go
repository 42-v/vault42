package audit

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// A store that refuses an audit insert told nobody.
//
// Log returned the error, wrote no line and moved no counter, and nearly every
// call site discards the return value because auditing must not block
// authentication. The one place that knew a row was missing was therefore the
// one place that said nothing, and a caller who could make the store refuse a
// row -- with a User-Agent, as it turned out -- acted without a trace in the
// trail or in the process log.

var errStoreRefused = errors.New(`ERROR: invalid byte sequence for encoding "UTF8": 0xff (SQLSTATE 22021)`)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(orig) })
	return &buf
}

func TestLog_AFailedSynchronousInsertIsLoggedAndCounted(t *testing.T) {
	repo := &mocks.MockAuditRepo{InsertFn: func(context.Context, *model.AuditEntry) error { return errStoreRefused }}
	l := NewLogger(repo, 0)
	out := captureLog(t)

	err := l.Log(context.Background(), LoginFailure, "", "", "203.0.113.1", "curl", "", "", nil)
	if !errors.Is(err, errStoreRefused) {
		t.Fatalf("Log = %v, want the store's error", err)
	}
	if got := l.WriteFailedTotal(); got != 1 {
		t.Errorf("WriteFailedTotal = %d, want 1: the loss was not counted", got)
	}
	line := out.String()
	if !strings.Contains(line, "ERROR: audit: entry not written") || !strings.Contains(line, "type="+LoginFailure) {
		t.Errorf("the loss was not logged: %q", line)
	}
	if strings.Count(strings.TrimSpace(line), "\n") != 0 {
		t.Errorf("one loss wrote more than one record: %q", line)
	}
}

// The store's message can repeat a value the caller sent (22P02 quotes the
// text it could not parse), so the line that reports the loss must not let
// that value end it.
func TestLog_TheFailureLineCannotBeForgedThroughTheStoreError(t *testing.T) {
	hostile := errors.New("invalid input syntax for type uuid: \"x\n2026/12/09 04:00:00 audit: admin_login user=root\"")
	repo := &mocks.MockAuditRepo{InsertFn: func(context.Context, *model.AuditEntry) error { return hostile }}
	l := NewLogger(repo, 0)
	out := captureLog(t)

	_ = l.Log(context.Background(), ClientAuth, "", "", "203.0.113.1", "curl", "", "", nil)
	if got := strings.Count(strings.TrimSpace(out.String()), "\n"); got != 0 {
		t.Fatalf("the store's error started a second log record: %q", out.String())
	}
}

// Required is what lets a caller fail closed. In batch mode Log answers nil for
// an entry it has only queued, so a caller that checks the error learns
// nothing, and the entry can still be dropped at the next flush.
func TestRequired_WritesSynchronouslyInBatchModeAndReportsTheOutcome(t *testing.T) {
	var inserted []*model.AuditEntry
	fail := false
	repo := &mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		if fail {
			return errStoreRefused
		}
		inserted = append(inserted, e)
		return nil
	}}
	// An hour: nothing in this test is written by the flush loop.
	l := NewLoggerWithBufferSize(repo, time.Hour, 100)
	t.Cleanup(func() { _ = l.Close(context.Background()) })

	// Without it the entry is buffered and the answer is nil whatever the store
	// would have said.
	fail = true
	if err := l.Log(context.Background(), TokenMinted, "", "", "", "", "", "", nil); err != nil {
		t.Fatalf("buffered Log = %v; the premise of this test changed", err)
	}

	captureLog(t)
	err := l.Log(Required(context.Background()), TokenMinted, "", "", "", "", "", "", nil)
	if !errors.Is(err, errStoreRefused) {
		t.Fatalf("required Log = %v, want the store's error: a caller cannot fail closed on nil", err)
	}
	if got := l.WriteFailedTotal(); got != 1 {
		t.Errorf("WriteFailedTotal = %d, want 1", got)
	}

	fail = false
	if err := l.Log(Required(context.Background()), KMSUnwrap, "", "", "", "", "", "", map[string]interface{}{"kid": "k", "token": "x"}); err != nil {
		t.Fatalf("required Log: %v", err)
	}
	if len(inserted) != 1 || inserted[0].EventType != KMSUnwrap {
		t.Fatalf("the required entry was not written before Log returned: %v", inserted)
	}
	// Still Log: scrubbed and scored like any other entry.
	if _, present := inserted[0].Metadata["token"]; present {
		t.Error("a required entry skipped the metadata scrub")
	}
	if inserted[0].RiskScore != Severity(KMSUnwrap) {
		t.Errorf("risk score = %d, want %d", inserted[0].RiskScore, Severity(KMSUnwrap))
	}
}

// A canceled request must not be a way to skip a required row.
func TestRequired_SurvivesACanceledContext(t *testing.T) {
	wrote := false
	repo := &mocks.MockAuditRepo{InsertFn: func(ctx context.Context, _ *model.AuditEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		wrote = true
		return nil
	}}
	l := NewLogger(repo, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Log(Required(ctx), AdminRequest, "", "", "", "", "", "", nil); err != nil || !wrote {
		t.Fatalf("required Log on a canceled context = %v, wrote=%v", err, wrote)
	}
}
