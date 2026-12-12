package main

import (
	"context"
	"errors"
	"testing"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
)

// recordingAuditRepo keeps what the audit logger inserts. Only Insert is
// implemented: a logger built with no flush interval writes each entry as it is
// logged, and a call to anything else is one this file does not expect.
type recordingAuditRepo struct {
	repository.AuditRepository
	entries []*model.AuditEntry
	err     error
}

func (r *recordingAuditRepo) Insert(_ context.Context, entry *model.AuditEntry) error {
	r.entries = append(r.entries, entry)
	return r.err
}

// A per-app override refused at send has to be findable afterwards by someone
// who was not reading the log that minute (R5-PLAT-5). The hook is the only
// thing that puts it in the audit trail, so the row it writes is pinned here:
// which event, which app, which template.
func TestAuditOverrideRefusals_WritesTheAppAndTheTemplate(t *testing.T) {
	repo := &recordingAuditRepo{}
	hook := auditOverrideRefusals(audit.NewLoggerWithBufferSize(repo, 0, 0))

	hook(context.Background(), "acme", "email_otp")

	if len(repo.entries) != 1 {
		t.Fatalf("audit rows written = %d, want 1", len(repo.entries))
	}
	got := repo.entries[0]
	if got.EventType != audit.EmailOverrideRefused {
		t.Errorf("event type = %q, want %q", got.EventType, audit.EmailOverrideRefused)
	}
	if got.ClientID != "acme" {
		t.Errorf("client id = %q, want the app the override belongs to", got.ClientID)
	}
	if got.UserID != "" {
		t.Errorf("user id = %q, want none: the row is about an app's template, not a recipient", got.UserID)
	}
	if tmpl, _ := got.Metadata["template"].(string); tmpl != "email_otp" {
		t.Errorf("metadata template = %v, want email_otp", got.Metadata["template"])
	}
}

// The hook runs after the mail has gone out on the built-in template. An audit
// store that refuses the row must not turn that into a failed send, which is
// why the hook has no error to return and must not panic either.
func TestAuditOverrideRefusals_AFailedWriteDoesNotReachTheSendPath(t *testing.T) {
	repo := &recordingAuditRepo{err: errors.New("audit store unavailable")}
	hook := auditOverrideRefusals(audit.NewLoggerWithBufferSize(repo, 0, 0))

	hook(context.Background(), "acme", "password_reset")

	if len(repo.entries) != 1 {
		t.Fatalf("audit writes attempted = %d, want 1", len(repo.entries))
	}
}
