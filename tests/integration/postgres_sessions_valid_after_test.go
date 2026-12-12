package integration_test

import (
	"context"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository/postgres"
	"github.com/42-v/vault42/internal/revocation"
)

// Migration 048 against the real privilege model: both planes can stamp
// sessions_valid_after, neither can choose what is stamped, and the value the
// repository reads back refuses a token issued before it.
func TestSessionsValidAfterIsStampedByBothPlanesAndChosenByNeither(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	applyRealGrants(t, adminPool)
	ownerDB := &postgres.DB{Pool: adminPool}
	appPool := appRolePool(t, adminPool)
	gatewayPool := adminRolePool(t, adminPool)
	app := postgres.NewUserRepo(&postgres.DB{Pool: appPool})
	gateway := postgres.NewUserRepo(&postgres.DB{Pool: gatewayPool})

	t.Run("a new account has revoked nothing", func(t *testing.T) {
		u := seedAccountStateUser(t, ctx, ownerDB, "sva-default@test.com")
		got, err := app.GetByID(ctx, u.ID)
		if err != nil || got == nil {
			t.Fatalf("GetByID: %v, %v", got, err)
		}
		if got.SessionsValidAfter != nil {
			t.Errorf("a fresh account has sessions_valid_after = %v; an upgrade would sign every user out", got.SessionsValidAfter)
		}
		if err := revocation.StateOf(got).Admits(time.Now().Add(-24*time.Hour), time.Now()); err != nil {
			t.Errorf("a fresh account refuses a day-old token: %v", err)
		}
	})

	for name, repo := range map[string]*postgres.UserRepo{"vault_app": app, "vault_admin": gateway} {
		t.Run(name+" ends the sessions of one account", func(t *testing.T) {
			u := seedAccountStateUser(t, ctx, ownerDB, "sva-"+name+"@test.com")
			other := seedAccountStateUser(t, ctx, ownerDB, "sva-other-"+name+"@test.com")
			before := time.Now().Add(-2 * time.Second)

			stamp, err := repo.InvalidateSessions(ctx, u.ID)
			if err != nil {
				t.Fatalf("%s cannot stamp sessions_valid_after, so the revocation it reports never "+
					"reaches an issued access token: %v", name, err)
			}
			// Read back through BOTH roles: the web server is the reader
			// whichever plane wrote.
			for reader, r := range map[string]*postgres.UserRepo{"vault_app": app, "vault_admin": gateway} {
				got, err := r.GetByID(ctx, u.ID)
				if err != nil || got == nil || got.SessionsValidAfter == nil {
					t.Fatalf("GetByID as %s after the stamp = %+v, %v", reader, got, err)
				}
				// The start of the next second: nothing minted in the second of
				// the revocation survives it.
				if stamp.Nanosecond() != 0 || !got.SessionsValidAfter.Equal(stamp) {
					t.Errorf("sessions_valid_after reads %v, InvalidateSessions returned %v; want one whole second", got.SessionsValidAfter, stamp)
				}
				if got.SessionsValidAfter.Before(before) || got.SessionsValidAfter.After(time.Now().Add(3*time.Second)) {
					t.Errorf("sessions_valid_after = %v, want about now", got.SessionsValidAfter)
				}
				state := revocation.StateOf(got)
				if err := state.Admits(time.Now().Add(-time.Minute), time.Now()); err == nil {
					t.Error("a token issued a minute before the revocation is still admitted")
				}
				if err := state.Admits(time.Now().Add(3*time.Second), time.Now()); err != nil {
					t.Errorf("a token issued after the revocation is refused: %v", err)
				}
			}
			if got, _ := app.GetByID(ctx, other.ID); got == nil || got.SessionsValidAfter != nil {
				t.Errorf("another account's sessions were ended too: %+v", got)
			}
		})
	}

	// The direction 024 worried about, in both directions: a writer that could
	// choose the value could un-revoke every token an account was ever issued,
	// or refuse its logins until a date of its choosing.
	t.Run("the value written is replaced by the server clock", func(t *testing.T) {
		u := seedAccountStateUser(t, ctx, ownerDB, "sva-direction@test.com")
		if _, err := app.InvalidateSessions(ctx, u.ID); err != nil {
			t.Fatalf("InvalidateSessions: %v", err)
		}
		for what, value := range map[string]any{
			"the distant past":   time.Unix(0, 0),
			"the distant future": time.Now().Add(100 * 365 * 24 * time.Hour),
			"NULL":               nil,
		} {
			before := time.Now().Add(-2 * time.Second)
			if _, err := appPool.Exec(ctx, `UPDATE auth.users SET sessions_valid_after = $2 WHERE id = $1`, u.ID, value); err != nil {
				t.Fatalf("write %s: %v", what, err)
			}
			var got *time.Time
			if err := adminPool.QueryRow(ctx, `SELECT sessions_valid_after FROM auth.users WHERE id = $1`, u.ID).Scan(&got); err != nil {
				t.Fatalf("read back: %v", err)
			}
			if got == nil || got.Before(before) || got.After(time.Now().Add(3*time.Second)) {
				t.Errorf("vault_app wrote %s into sessions_valid_after and the row holds %v; "+
					"the column must only ever say now", what, got)
			}
		}
	})

	t.Run("the fleet-wide control stamps every account, tombstones included", func(t *testing.T) {
		a := seedAccountStateUser(t, ctx, ownerDB, "sva-all-a@test.com")
		b := seedAccountStateUser(t, ctx, ownerDB, "sva-all-b@test.com")
		if err := gateway.InvalidateAllSessions(ctx); err != nil {
			t.Fatalf("vault_admin cannot run the revoke-all stamp: %v", err)
		}
		for _, id := range []string{a.ID, b.ID} {
			if got, _ := app.GetByID(ctx, id); got == nil || got.SessionsValidAfter == nil {
				t.Errorf("account %s was not stamped by InvalidateAllSessions", id)
			}
		}
	})
}

// The owner predicate on the single-device writes: a caller that names another
// account's device changes nothing.
func TestDeviceWritesAreScopedToTheirOwner(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()
	db := &postgres.DB{Pool: adminPool}
	repo := postgres.NewDeviceRepo(db)

	owner := seedAccountStateUser(t, ctx, db, "device-owner@test.com")
	stranger := seedAccountStateUser(t, ctx, db, "device-stranger@test.com")
	d := &model.Device{
		ID: "8f1b0c1e-3b0a-4a39-9d0f-6c6f1d2a7a01", UserID: owner.ID, FingerprintHash: "fp-owner-scope",
		FriendlyName: "owner's laptop", IP: "10.0.0.1", UserAgent: "ua", CreatedAt: time.Now(),
	}
	if err := repo.Create(ctx, d); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := repo.UpdateFriendlyName(ctx, d.ID, stranger.ID, "pwned"); err != nil {
		t.Fatalf("UpdateFriendlyName: %v", err)
	}
	if err := repo.UpdateLastSeen(ctx, d.ID, stranger.ID, "203.0.113.66"); err != nil {
		t.Fatalf("UpdateLastSeen: %v", err)
	}
	if err := repo.Trust(ctx, d.ID, stranger.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Trust: %v", err)
	}
	got, err := repo.GetByID(ctx, d.ID)
	if err != nil || got == nil {
		t.Fatalf("GetByID: %v, %v", got, err)
	}
	if got.FriendlyName != "owner's laptop" || got.IP != "10.0.0.1" || got.Trusted {
		t.Errorf("a write naming another account changed the device: name=%q ip=%q trusted=%v",
			got.FriendlyName, got.IP, got.Trusted)
	}

	if err := repo.UpdateFriendlyName(ctx, d.ID, owner.ID, "renamed"); err != nil {
		t.Fatalf("UpdateFriendlyName as owner: %v", err)
	}
	if got, _ := repo.GetByID(ctx, d.ID); got == nil || got.FriendlyName != "renamed" {
		t.Errorf("the owner's rename did not land: %+v", got)
	}
}
