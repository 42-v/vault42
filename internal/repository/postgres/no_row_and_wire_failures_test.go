package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
)

// apTag answers a statement with a command tag and the given ready state.
func apTag(tag string, ready []byte) apPGReply {
	return func(string) []byte { return append(apMsg('C', apCStr(tag)), ready...) }
}

// An UPDATE or DELETE that names a row by id and matches none is an operator told an
// account was locked, unlocked, deactivated or removed when nothing changed. Each of
// these has to come back as its not-found error, never as nil.
func TestWritesThatMatchNoRowSayNotFound(t *testing.T) {
	ctx := context.Background()

	users := NewUserRepo(apStartPG(t, apPGRule{match: "UPDATE auth.users", reply: apTag("UPDATE 0", apReadyIdle())}))
	if err := users.LockUntil(ctx, "gone", time.Now().Add(time.Hour)); !errors.Is(err, repository.ErrUserNotUpdatable) {
		t.Errorf("LockUntil of no row: err = %v, want ErrUserNotUpdatable; the operator believes the account is locked", err)
	}
	if err := users.Unlock(ctx, "gone"); !errors.Is(err, repository.ErrUserNotUpdatable) {
		t.Errorf("Unlock of no row: err = %v, want ErrUserNotUpdatable", err)
	}

	admins := NewAdminUserRepo(apStartPG(t, apPGRule{match: "DELETE FROM auth.admin_users", reply: apTag("DELETE 0", apReadyIdle())}))
	if err := admins.Revoke(ctx, "gone"); !errors.Is(err, repository.ErrAdminNotFound) {
		t.Errorf("Revoke of no admin: err = %v, want ErrAdminNotFound", err)
	}

	clients := NewClientRepo(apStartPG(t, apPGRule{match: "UPDATE auth.clients", reply: apTag("UPDATE 0", apReadyIdle())}))
	if err := clients.Deactivate(ctx, "gone"); !errors.Is(err, repository.ErrClientNotFound) {
		t.Errorf("Deactivate of no client: err = %v, want ErrClientNotFound; the client would still authenticate", err)
	}
}

// The blob owner lock is a transaction around the whole write. Begin, the advisory
// lock and the commit can each be refused, and each refusal must reach the caller
// named for its step. A refused lock must not run the write at all: unlocked, two
// uploads race the quota it protects.
func TestBlobOwnerLockFailsLoudlyAtEveryStep(t *testing.T) {
	beginOK := apPGRule{match: "begin", reply: apTag("BEGIN", apReadyInTx())}
	lockOK := apPGRule{match: "pg_advisory_xact_lock", reply: apTag("SELECT 1", apReadyInTx())}
	refuse := func(ready []byte) apPGReply {
		return func(string) []byte { return append(apErrorResponse("57014", "canceling statement"), ready...) }
	}

	tests := []struct {
		name     string
		rules    []apPGRule
		wantStep string
		wantRan  bool
	}{
		{
			name:     "begin refused",
			rules:    []apPGRule{{match: "begin", reply: refuse(apReadyIdle())}},
			wantStep: "begin blob owner lock",
		},
		{
			name:     "lock refused",
			rules:    []apPGRule{{match: "pg_advisory_xact_lock", reply: refuse(apReadyTxFailed())}, beginOK},
			wantStep: "lock blob owner",
		},
		{
			name:     "commit refused",
			rules:    []apPGRule{{match: "commit", reply: refuse(apReadyIdle())}, lockOK, beginOK},
			wantStep: "commit blob write",
			wantRan:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ran := false
			err := NewBlobRepo(apStartPG(t, tc.rules...)).WithSubjectWriteLock(context.Background(), "p-1",
				func(context.Context) error { ran = true; return nil })
			if err == nil {
				t.Fatal("the write was reported done while the database refused it")
			}
			if !strings.Contains(err.Error(), tc.wantStep) {
				t.Errorf("err = %v, want it to name the %q step", err, tc.wantStep)
			}
			if ran != tc.wantRan {
				t.Errorf("write ran = %v, want %v", ran, tc.wantRan)
			}
		})
	}
}

// Regenerating backup codes is one transaction. Each step the database refuses
// fails the call, named for its step, and stops what comes after it.
func TestBackupCodeReplaceFailsLoudlyAtEveryStep(t *testing.T) {
	ok := func(tag string) apPGReply { return apTag(tag, apReadyInTx()) }
	refuse := func(ready []byte) apPGReply {
		return func(string) []byte { return append(apErrorResponse("57014", "canceling statement"), ready...) }
	}
	tests := []struct {
		name       string
		failing    string
		ready      []byte
		wantStep   string
		wantInsert bool
	}{
		{"begin refused", "begin", apReadyIdle(), "replace backup codes", false},
		{"lock refused", "pg_advisory_xact_lock", apReadyTxFailed(), "lock backup codes", false},
		{"invalidate refused", "UPDATE auth.backup_codes", apReadyTxFailed(), "invalidate backup codes", false},
		{"insert refused", "INSERT INTO auth.backup_codes", apReadyTxFailed(), "create backup codes", true},
		{"commit refused", "commit", apReadyIdle(), "replace backup codes", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inserted := false
			rules := []apPGRule{{match: tc.failing, reply: refuse(tc.ready)}}
			if tc.failing == "INSERT INTO auth.backup_codes" {
				rules[0].reply = func(q string) []byte { inserted = true; return refuse(tc.ready)(q) }
			}
			rules = append(rules,
				apPGRule{match: "begin", reply: ok("BEGIN")},
				apPGRule{match: "pg_advisory_xact_lock", reply: ok("SELECT 1")},
				apPGRule{match: "UPDATE auth.backup_codes", reply: ok("UPDATE 10")},
				apPGRule{match: "INSERT INTO auth.backup_codes", reply: func(string) []byte {
					inserted = true
					return apTag("INSERT 0 1", apReadyInTx())("")
				}},
			)
			codes := []*model.BackupCode{{ID: "c-1", CodeHash: "h-1", CreatedAt: time.Now()}}

			err := NewBackupCodeRepo(apStartPG(t, rules...)).ReplaceAllForUser(context.Background(), "u-1", codes)

			if err == nil || !strings.HasPrefix(err.Error(), tc.wantStep+": ") {
				t.Fatalf("err = %v, want it to name the %q step", err, tc.wantStep)
			}
			if inserted != tc.wantInsert {
				t.Errorf("insert reached = %v, want %v", inserted, tc.wantInsert)
			}
		})
	}
}

// The countries a user has logged in from feed the new-country notice and the data
// export. A short list read as the whole list tells the user a country is new when it
// is not, and leaves it out of their export, so every way the read can fail is an error.
func TestLoginCountryListFailsRatherThanReturnAShortList(t *testing.T) {
	ctx := context.Background()
	cols := apRowDesc(apCol{"country_code", 25, -1}, apCol{"first_seen_at", 1184, 8})

	if _, err := NewLoginCountryRepo(deadPool(t)).ListByUser(ctx, "u-1"); err == nil {
		t.Error("ListByUser returned no error against an unreachable database")
	}

	unreadable := NewLoginCountryRepo(apStartPG(t, apPGRule{match: "auth.login_countries", reply: func(string) []byte {
		out := append(append([]byte{}, cols...), apDataRow(apText("SK"), apText("not a timestamp"))...)
		out = append(out, apMsg('C', apCStr("SELECT 1"))...)
		return append(out, apReadyIdle()...)
	}}))
	if got, err := unreadable.ListByUser(ctx, "u-1"); err == nil {
		t.Errorf("a row the scanner cannot read was skipped: got %d countries and no error", len(got))
	}

	cut := NewLoginCountryRepo(apStartPG(t, apPGRule{match: "auth.login_countries", reply: func(string) []byte {
		out := append(append([]byte{}, cols...), apDataRow(apText("SK"), apText("2026-11-01 10:00:00+00"))...)
		out = append(out, apErrorResponse("57P01", "terminating connection due to administrator command")...)
		return append(out, apReadyIdle()...)
	}}))
	if got, err := cut.ListByUser(ctx, "u-1"); err == nil {
		t.Errorf("a stream cut after %d row(s) was returned as the whole list", len(got))
	}
}
