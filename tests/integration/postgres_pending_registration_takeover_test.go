package integration_test

import (
	"context"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository/postgres"
	"github.com/42-v/vault42/internal/service"
)

// V42C-19 against a real PostgreSQL, as vault_app: SupersedePendingRegistration
// takes over a never-verified signup in one statement (verified, "!oauth", the
// provider's profile, the earlier registrant's password history gone, their
// verification link dead), and refuses every row that is not pending.
func TestSupersedePendingRegistrationTakesOnlyAPendingRow(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()
	applyRealGrants(t, adminPool)
	ownerDB := &postgres.DB{Pool: adminPool}
	appDB := &postgres.DB{Pool: appRolePool(t, adminPool)}
	app := postgres.NewUserRepo(appDB)
	history := postgres.NewPasswordHistoryRepo(appDB)

	t.Run("a pending signup is taken over", func(t *testing.T) {
		u := seedAccountStateUser(t, ctx, ownerDB, "takeover-pending@test.com")
		if err := history.Create(ctx, &model.PasswordHistory{
			ID: randomID(), UserID: u.ID, PasswordHash: u.PasswordHash, CreatedAt: time.Now(),
		}); err != nil {
			t.Fatalf("seed history: %v", err)
		}
		ok, err := app.SupersedePendingRegistration(ctx, u.ID, "Owner", "https://avatars.example.com/o.png")
		if err != nil || !ok {
			t.Fatalf("SupersedePendingRegistration as vault_app = (%v, %v), want (true, nil)", ok, err)
		}
		got, err := app.GetByID(ctx, u.ID)
		if err != nil || got == nil {
			t.Fatalf("GetByID: %v %v", got, err)
		}
		if !got.EmailVerified || got.PasswordHash != "!oauth" || got.DisplayName != "Owner" {
			t.Errorf("after takeover: verified=%v hash=%q name=%q; want verified, \"!oauth\", Owner",
				got.EmailVerified, got.PasswordHash, got.DisplayName)
		}
		if h, err := history.GetRecentByUser(ctx, u.ID, 10); err != nil || len(h) != 0 {
			t.Errorf("the earlier registrant's password history survived: %d rows, %v", len(h), err)
		}
		// The stranger's verification link was minted for their password.
		if ok, err := app.VerifyEmailForPassword(ctx, u.ID, service.PasswordDigest(u.PasswordHash)); err != nil || ok {
			t.Errorf("the earlier registrant's link still verifies: ok=%v err=%v", ok, err)
		}
		// A second takeover finds the row verified and changes nothing.
		if ok, err := app.SupersedePendingRegistration(ctx, u.ID, "Other", ""); err != nil || ok {
			t.Errorf("a taken-over row was taken over again: ok=%v err=%v", ok, err)
		}
	})

	for _, tc := range []struct {
		name string
		set  string
	}{
		{"a verified account", `email_verified = TRUE`},
		{"an account that has signed in", `last_login_at = NOW()`},
		{"a banned account", `banned = TRUE`},
		{"a disabled account", `disabled = TRUE`},
		{"an account under a forced reset", `must_reset_password = TRUE`},
	} {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			u := seedAccountStateUser(t, ctx, ownerDB, "takeover-"+randomID()[:8]+"@test.com")
			if _, err := adminPool.Exec(ctx, `UPDATE auth.users SET `+tc.set+` WHERE id = $1`, u.ID); err != nil { // #nosec G202 -- fixed test strings
				t.Fatalf("set %s: %v", tc.set, err)
			}
			ok, err := app.SupersedePendingRegistration(ctx, u.ID, "Attacker", "")
			if err != nil || ok {
				t.Fatalf("SupersedePendingRegistration = (%v, %v), want (false, nil)", ok, err)
			}
			got, err := app.GetByID(ctx, u.ID)
			if err != nil || got == nil {
				t.Fatalf("GetByID: %v %v", got, err)
			}
			if got.PasswordHash != u.PasswordHash || got.DisplayName == "Attacker" {
				t.Errorf("a refused takeover changed the row: hash=%q name=%q", got.PasswordHash, got.DisplayName)
			}
		})
	}
}
