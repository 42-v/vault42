package integration_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository/postgres"
)

// Migration 045 stores the authentication instant a family was opened with, so a
// rotation of a federated login restates the identity provider's auth_time
// instead of the callback instant the family was born at. A rotation states the
// stored value as auth_time, so it has the same two properties 038 gives the
// DPoP binding, and for the same reason: moving it later makes a session look
// freshly authenticated to a relying party's max_age check.
//
//   - a family that HAS an instant keeps it, whatever a successor is handed;
//   - a family opened WITHOUT one (a password login) does not acquire one.
func TestRefreshFamilyAuthTimeIsInheritedNotSupplied(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()

	db := &postgres.DB{Pool: pool}
	userRepo := postgres.NewUserRepo(db)
	repo := postgres.NewRefreshTokenRepo(db)
	ctx := context.Background()

	user := makeUser("rt-authtime@test.com")
	if err := userRepo.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	idpAuthTime := time.Now().UTC().Add(-5 * time.Hour).Truncate(time.Microsecond)
	later := time.Now().UTC().Truncate(time.Microsecond)

	row := func(hash, familyID string, authTime time.Time) *model.RefreshToken {
		now := time.Now().UTC().Truncate(time.Microsecond)
		return &model.RefreshToken{
			ID: randomID(), UserID: user.ID, TokenHash: hash,
			FamilyID: familyID, FamilyAuthTime: authTime,
			ExpiresAt: now.Add(24 * time.Hour), CreatedAt: now,
		}
	}
	readBack := func(t *testing.T, hash string) *model.RefreshToken {
		t.Helper()
		got, err := repo.GetByTokenHash(ctx, hash)
		if err != nil {
			t.Fatalf("GetByTokenHash(%s): %v", hash, err)
		}
		if got == nil {
			t.Fatalf("row %s was not inserted", hash)
		}
		return got
	}

	t.Run("the first row of a federated family records the provider's instant", func(t *testing.T) {
		fam := randomID()
		if err := repo.Create(ctx, row("authtime-first", fam, idpAuthTime)); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if got := readBack(t, "authtime-first").FamilyAuthTime; !got.Equal(idpAuthTime) {
			t.Errorf("FamilyAuthTime = %v, want %v", got, idpAuthTime)
		}
	})

	t.Run("a successor cannot move the family's instant", func(t *testing.T) {
		fam := randomID()
		if err := repo.Create(ctx, row("authtime-move-1", fam, idpAuthTime)); err != nil {
			t.Fatalf("Create first: %v", err)
		}
		if err := repo.Create(ctx, row("authtime-move-2", fam, later)); err != nil {
			t.Fatalf("Create successor: %v", err)
		}
		if got := readBack(t, "authtime-move-2").FamilyAuthTime; !got.Equal(idpAuthTime) {
			t.Errorf("the successor carries %v, want %v; a rotation chose the auth_time its "+
				"successors state", got, idpAuthTime)
		}
	})

	t.Run("a password family does not acquire an instant", func(t *testing.T) {
		fam := randomID()
		if err := repo.Create(ctx, row("authtime-pw-1", fam, time.Time{})); err != nil {
			t.Fatalf("Create first: %v", err)
		}
		if got := readBack(t, "authtime-pw-1").FamilyAuthTime; !got.IsZero() {
			t.Errorf("a family opened without an instant reads back %v, want the zero time", got)
		}
		if err := repo.Create(ctx, row("authtime-pw-2", fam, later)); err != nil {
			t.Fatalf("Create successor: %v", err)
		}
		if got := readBack(t, "authtime-pw-2").FamilyAuthTime; !got.IsZero() {
			t.Errorf("a password family acquired the instant %v from a successor", got)
		}
	})

	t.Run("CreateWithinCap inherits identically", func(t *testing.T) {
		fam := randomID()
		if err := repo.CreateWithinCap(ctx, row("authtime-cap-1", fam, idpAuthTime), 10); err != nil {
			t.Fatalf("CreateWithinCap first: %v", err)
		}
		if err := repo.CreateWithinCap(ctx, row("authtime-cap-2", fam, later), 10); err != nil {
			t.Fatalf("CreateWithinCap successor: %v", err)
		}
		if got := readBack(t, "authtime-cap-2").FamilyAuthTime; !got.Equal(idpAuthTime) {
			t.Errorf("the capped insert path carries %v, want %v", got, idpAuthTime)
		}
	})
}

// The column needs no grant of its own: 001 grants vault_app INSERT and SELECT
// on auth.refresh_tokens at table level, and 038 narrowed UPDATE to (used,
// revoked). This runs both halves as the real role with the real grants, which
// the rest of the suite (owner connection, stripRoleGrants) cannot see.
func TestVaultAppWritesButCannotRewriteAFamilyAuthTime(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	applyRealGrants(t, adminPool)
	appPool := appRolePool(t, adminPool)
	appRepo := postgres.NewRefreshTokenRepo(&postgres.DB{Pool: appPool})

	userRepo := postgres.NewUserRepo(&postgres.DB{Pool: adminPool})
	user := makeUser("rt-authtime-grant@test.com")
	if err := userRepo.Create(ctx, user); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	idpAuthTime := now.Add(-5 * time.Hour)
	tok := &model.RefreshToken{
		ID: randomID(), UserID: user.ID, TokenHash: "grant-authtime", FamilyID: randomID(),
		FamilyAuthTime: idpAuthTime, ExpiresAt: now.Add(24 * time.Hour), CreatedAt: now,
	}

	t.Run("a federated login opens its family as vault_app", func(t *testing.T) {
		if err := appRepo.Create(ctx, tok); err != nil {
			t.Fatalf("vault_app cannot open a federated session: %v", err)
		}
		got, err := appRepo.GetByTokenHash(ctx, "grant-authtime")
		if err != nil || got == nil {
			t.Fatalf("read back as vault_app: %v", err)
		}
		if !got.FamilyAuthTime.Equal(idpAuthTime) {
			t.Errorf("FamilyAuthTime = %v, want %v", got.FamilyAuthTime, idpAuthTime)
		}
	})

	t.Run("rewriting family_auth_time is refused", func(t *testing.T) {
		_, err := appPool.Exec(ctx,
			`UPDATE auth.refresh_tokens SET family_auth_time = NOW() WHERE id = $1`, tok.ID)
		if err == nil || (!strings.Contains(err.Error(), "42501") && !strings.Contains(err.Error(), "permission denied")) {
			t.Fatalf("vault_app moved a family's authentication instant (err=%v); every rotation "+
				"after it would claim a fresh login", err)
		}
	})
}
