package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/42-v/vault42/internal/model"
)

// deadPool returns a pool whose connections can never be established. pgxpool
// connects lazily, so construction succeeds and every query fails — which is
// exactly the shape of a database outage at runtime.
func deadPool(t *testing.T) *DB {
	t.Helper()
	// Port 1 is reserved and nothing listens there.
	pool, err := pgxpool.New(context.Background(), "postgres://vault:vault@127.0.0.1:1/vault?connect_timeout=1")
	if err != nil {
		t.Fatalf("build pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return &DB{Pool: pool}
}

// The white-label email repositories decide what a tenant's mail looks like and
// who it comes from. If a read failure returned a nil branding with a nil error,
// the mailer would silently fall back to the global template and send under the
// operator's own From address — a tenant's mail going out branded as somebody
// else's, with no error anywhere to explain it. Every one of these must surface
// the failure instead of degrading quietly.
func TestEmailBrandingRepo_SurfacesDatabaseFailures(t *testing.T) {
	repo := NewEmailBrandingRepo(deadPool(t))
	ctx := context.Background()

	if _, err := repo.Get(ctx, "beon3"); err == nil {
		t.Error("Get returned no error against an unreachable database")
	}
	if _, err := repo.List(ctx); err == nil {
		t.Error("List returned no error against an unreachable database")
	}
	if err := repo.Upsert(ctx, &model.EmailBranding{App: "beon3", AppName: "BeOn3"}); err == nil {
		t.Error("Upsert reported success against an unreachable database")
	}
	if err := repo.Delete(ctx, "beon3"); err == nil {
		t.Error("Delete reported success against an unreachable database")
	}
}

func TestEmailTemplateRepo_SurfacesDatabaseFailures(t *testing.T) {
	repo := NewEmailTemplateRepo(deadPool(t))
	ctx := context.Background()

	if _, err := repo.Get(ctx, "beon3", "verify_email"); err == nil {
		t.Error("Get returned no error against an unreachable database")
	}
	if _, err := repo.ListByApp(ctx, "beon3"); err == nil {
		t.Error("ListByApp returned no error against an unreachable database")
	}
	if _, err := repo.List(ctx); err == nil {
		t.Error("List returned no error against an unreachable database")
	}
	if err := repo.Upsert(ctx, &model.EmailTemplate{App: "beon3", TemplateName: "verify_email"}); err == nil {
		t.Error("Upsert reported success against an unreachable database")
	}
	if err := repo.Delete(ctx, "beon3", "verify_email"); err == nil {
		t.Error("Delete reported success against an unreachable database")
	}
}

// A malformed connection string must be rejected at construction. Returning a
// usable *DB here would defer the failure to the first query, long after the
// process has reported itself healthy.
func TestNew_RejectsMalformedConnString(t *testing.T) {
	if _, err := New(context.Background(), "://not a dsn", 5); err == nil {
		t.Error("New accepted a malformed connection string")
	}
}

// The TOTP secret is the MFA seed. A write that fails must say so — a silent
// failure here enrolls a user in TOTP whose secret was never stored, locking them
// out of their own account at the next login.
func TestTOTPRepo_SurfacesDatabaseFailures(t *testing.T) {
	repo := NewTOTPRepo(deadPool(t))
	ctx := context.Background()

	err := repo.Create(ctx, &model.TOTPSecret{
		ID: "t-1", UserID: "u-1", SecretEnc: "enc",
	})
	if err == nil {
		t.Error("Create reported success against an unreachable database")
	}
	if _, err := repo.GetByUserID(ctx, "u-1"); err == nil {
		t.Error("GetByUserID returned no error, an enrolled user would look like they have no TOTP")
	}
	if err := repo.MarkVerified(ctx, "t-1"); err == nil {
		t.Error("MarkVerified reported success against an unreachable database")
	}
	if err := repo.DeleteByUserID(ctx, "u-1"); err == nil {
		t.Error("DeleteByUserID reported success, a user disabling TOTP would keep the old secret")
	}
	if err := repo.DeleteUnverifiedByUserID(ctx, "u-1"); err == nil {
		t.Error("DeleteUnverifiedByUserID reported success against an unreachable database")
	}
}

// The second-factor lockout store fails closed in the service, which only works
// if every one of its calls reports a database it cannot reach.
func TestMFALockoutRepo_SurfacesDatabaseFailures(t *testing.T) {
	repo := NewMFALockoutRepo(deadPool(t))
	ctx := context.Background()
	never := func(int) time.Time { return time.Time{} }

	if row, err := repo.Get(ctx, "u-1"); err == nil || row != nil {
		t.Errorf("Get = %v, %v; a lock that cannot be read would read as none", row, err)
	}
	if row, err := repo.RecordFailure(ctx, "u-1", time.Now(), never); err == nil || row != nil {
		t.Errorf("RecordFailure = %v, %v; a failure that was not counted was reported counted", row, err)
	}
	if err := repo.Clear(ctx, "u-1"); err == nil {
		t.Error("Clear reported success against an unreachable database")
	}
	if ok, err := repo.ResetUnlock(ctx, "u-1", 40, 2); err == nil || ok {
		t.Errorf("ResetUnlock = %v, %v against an unreachable database", ok, err)
	}
}

// RecordFailure is one transaction: the count, the lock it earned and the
// commit. Each refused step fails the call, so a lock is never reported that
// was not stored.
func TestMFALockoutRepo_RecordFailureFailsAtEveryStep(t *testing.T) {
	counted := func(string) []byte {
		reply := apRowDesc(apTextCol("user_id"), apCol{name: "failed_count", oid: apOIDInt4, size: 4},
			apCol{name: "locked_until", oid: apOIDTimestamptz, size: 8},
			apCol{name: "reset_unlocks", oid: apOIDInt4, size: 4},
			apCol{name: "updated_at", oid: apOIDTimestamptz, size: 8})
		reply = append(reply, apDataRow(apText("u-1"), apText("10"), nil, apText("0"), apText("2026-01-01 00:00:00+00"))...)
		return append(append(reply, apMsg('C', apCStr("INSERT 0 1"))...), apReadyInTx()...)
	}
	refuse := func(ready []byte) apPGReply {
		return func(string) []byte { return append(apErrorResponse("57014", "canceling statement"), ready...) }
	}
	inTx := func(tag string) apPGReply {
		return func(string) []byte { return append(apMsg('C', apCStr(tag)), apReadyInTx()...) }
	}
	for name, failing := range map[string]apPGRule{
		"count refused":  {match: "INSERT INTO auth.mfa_lockouts", reply: refuse(apReadyTxFailed())},
		"lock refused":   {match: "UPDATE auth.mfa_lockouts", reply: refuse(apReadyTxFailed())},
		"commit refused": {match: "commit", reply: refuse(apReadyIdle())},
	} {
		t.Run(name, func(t *testing.T) {
			db := apStartPG(t, failing,
				apPGRule{match: "begin", reply: inTx("BEGIN")},
				apPGRule{match: "INSERT INTO auth.mfa_lockouts", reply: counted},
				apPGRule{match: "UPDATE auth.mfa_lockouts", reply: inTx("UPDATE 1")},
			)
			until := time.Now().Add(15 * time.Minute)

			row, err := NewMFALockoutRepo(db).RecordFailure(context.Background(), "u-1", time.Now(),
				func(int) time.Time { return until })

			if err == nil || row != nil || !strings.HasPrefix(err.Error(), "record mfa failure: ") {
				t.Fatalf("RecordFailure = %+v, %v; want the refused step reported", row, err)
			}
		})
	}
}

// The admin-user repository backs the break-glass gateway. A write that fails
// silently here is the worst kind: an operator locks an admin out, or revokes a
// compromised admin, is told it worked, and it did not. Every one of these must
// surface the failure.
func TestAdminUserRepo_SurfacesDatabaseFailures(t *testing.T) {
	repo := NewAdminUserRepo(deadPool(t))
	ctx := context.Background()
	admin := &model.AdminUser{ID: "a-1", Username: "root", PasswordHash: "$argon2id$h"}

	if err := repo.Create(ctx, admin); err == nil {
		t.Error("Create reported success against an unreachable database")
	}
	if _, err := repo.GetByID(ctx, "a-1"); err == nil {
		t.Error("GetByID returned no error against an unreachable database")
	}
	if _, err := repo.GetByUsername(ctx, "root"); err == nil {
		t.Error("GetByUsername returned no error against an unreachable database")
	}
	if _, err := repo.List(ctx); err == nil {
		t.Error("List returned no error against an unreachable database")
	}
	if _, err := repo.Count(ctx); err == nil {
		t.Error("Count returned no error against an unreachable database")
	}
	if err := repo.Update(ctx, admin); err == nil {
		t.Error("Update reported success against an unreachable database")
	}
	if _, err := repo.IncrementFailedLogin(ctx, "a-1"); err == nil {
		t.Error("IncrementFailedLogin returned no error — lockout counting would silently stop")
	}
	if err := repo.ResetFailedLogin(ctx, "a-1"); err == nil {
		t.Error("ResetFailedLogin reported success against an unreachable database")
	}
	if err := repo.LockUntil(ctx, "a-1", time.Now().Add(time.Hour)); err == nil {
		t.Error("LockUntil reported success — an admin believed locked would still be able to log in")
	}
	if err := repo.UpdateLastTOTPCounter(ctx, "a-1", 42); err == nil {
		t.Error("UpdateLastTOTPCounter reported success — TOTP replay protection depends on this persisting")
	}
	if err := repo.UpdateLastLogin(ctx, "a-1"); err == nil {
		t.Error("UpdateLastLogin reported success against an unreachable database")
	}
	if err := repo.Revoke(ctx, "a-1"); err == nil {
		t.Error("Revoke reported success — a compromised admin would remain active")
	}
	if err := repo.SetPendingTOTPSecret(ctx, "a-1", "enc"); err == nil {
		t.Error("SetPendingTOTPSecret reported success against an unreachable database")
	}
	if err := repo.EnrollTOTP(ctx, "a-1", "enc"); err == nil {
		t.Error("EnrollTOTP reported success — the admin would believe the second factor is on")
	}
	if err := repo.UpdatePassword(ctx, "a-1", "$argon2id$old", "$argon2id$new"); err == nil {
		t.Error("UpdatePassword reported success — the admin would believe the password changed")
	}
	if err := repo.RefundLoginAttempt(ctx, "a-1"); err == nil {
		t.Error("RefundLoginAttempt reported success against an unreachable database")
	}
}

// admin_config holds the admin token hash. A Set that fails silently would leave
// the operator holding a rotated token the server has never seen.
func TestAdminConfigRepo_SurfacesDatabaseFailures(t *testing.T) {
	repo := NewAdminConfigRepo(deadPool(t))
	ctx := context.Background()

	if _, err := repo.List(ctx); err == nil {
		t.Error("List returned no error against an unreachable database")
	}
	if _, err := repo.Get(ctx, "admin_token_hash"); err == nil {
		t.Error("Get returned no error against an unreachable database")
	}
	if err := repo.Set(ctx, "admin_token_hash", "$argon2id$h"); err == nil {
		t.Error("Set reported success — the operator would save a token the server never stored")
	}
	if err := repo.Delete(ctx, "admin_token_hash"); err == nil {
		t.Error("Delete reported success against an unreachable database")
	}
	// ClaimIfAbsent answers the cross-plane HMAC_SECRET check. Returning ("",
	// nil) here would read as "the other plane recorded an empty fingerprint",
	// a value no plane ever records, so the caller would report a disagreement
	// that is really a database outage and refuse to start over it.
	if _, err := repo.ClaimIfAbsent(ctx, "hmac_secret_fingerprint", "deadbeef"); err == nil {
		t.Error("ClaimIfAbsent reported success against an unreachable database")
	}
}

// The recovery escrow is the only copy of an erased account's details, and
// erasure fails closed on it: if Append silently reported success while writing
// nothing, DeleteAccount would proceed to destroy the account with no recoverable
// record at all. The whole fail-closed design rests on this error surfacing.
func TestAccountRecoveryRepo_SurfacesDatabaseFailures(t *testing.T) {
	repo := NewAccountRecoveryRepo(deadPool(t))
	ctx := context.Background()

	err := repo.Append(ctx, &model.AccountRecovery{
		ID: "r-1", Pseudonym: "p-1", Payload: []byte("ciphertext"),
	})
	if err == nil {
		t.Error("Append reported success against an unreachable database — erasure would proceed with no escrow")
	}

	if _, err := repo.List(ctx, 10, 0); err == nil {
		t.Error("List returned no error against an unreachable database")
	}
}

// The Postgres rate-limit backend is the fallback when Redis is absent. If
// Increment silently returned a zero count on failure, every request would look
// like the first one in its window and the limiter would stop limiting — the
// login endpoint would be wide open to brute force with no error anywhere.
func TestRateLimitRepo_SurfacesDatabaseFailures(t *testing.T) {
	repo := NewRateLimitRepo(deadPool(t))
	ctx := context.Background()

	n, err := repo.Increment(ctx, "login:203.0.113.1", time.Now())
	if err == nil {
		t.Error("Increment reported success against an unreachable database — the rate limiter would fail open")
	}
	if n > 0 {
		t.Errorf("a failed Increment returned a count of %d", n)
	}

	got, err := repo.Get(ctx, "login:203.0.113.1", time.Now())
	if err == nil {
		t.Error("Get returned no error, every window would read as empty and the limiter would fail open")
	}
	if got > 0 {
		t.Errorf("a failed Get returned a count of %d", got)
	}

	if err := repo.DeleteExpired(ctx, time.Now()); err == nil {
		t.Error("DeleteExpired reported success against an unreachable database")
	}
}
