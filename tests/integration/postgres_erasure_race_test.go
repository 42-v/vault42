package integration_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/repository/postgres"
	"github.com/42-v/vault42/internal/service"
)

// middleware.LiveAccount looks before the handler runs, so an erasure can finish between
// that look and the write. The row then lands on a tombstone, under a pseudonym nothing
// will ever purge again, which is the personal data erasure promised was gone. These run
// as the real role, because putting that right needs a privilege the role has to hold.
//
// The check saying "erased" stands in for the erasure landing in that window, which a test
// cannot otherwise hit on purpose.
func TestAWriteThatLosesTheRaceWithErasureLeavesNothingBehind(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	applyRealGrants(t, adminPool)
	appDB := &postgres.DB{Pool: appRolePool(t, adminPool)}
	ctx := context.Background()

	erased := func(context.Context, string) (bool, error) { return false, nil }
	masterKey, hmacKey := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)

	count := func(t *testing.T, table string) int {
		t.Helper()
		var n int
		if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return n
	}

	t.Run("a blob", func(t *testing.T) {
		svc := service.NewBlobService(postgres.NewBlobRepo(appDB), masterKey, hmacKey,
			service.BlobConfig{MaxBlobSize: 1 << 20, QuotaBytes: 1 << 30, MaxBlobsPerUser: 10})
		svc.SetLiveCheck(erased)

		_, err := svc.Upload(ctx, "gone-user", []byte("written after the purge"), "notes")

		if !errors.Is(err, service.ErrAccountErased) {
			t.Errorf("err = %v, want ErrAccountErased", err)
		}
		if n := count(t, "objects.blobs"); n != 0 {
			t.Errorf("%d blob rows survive on the tombstone", n)
		}
	})

	t.Run("an identity profile", func(t *testing.T) {
		svc := service.NewIdentityService(postgres.NewIdentityRepo(appDB), masterKey, hmacKey)
		svc.SetLiveCheck(erased)

		_, _, err := svc.PutProfile(ctx, "gone-user", &service.IdentityData{GivenName: "Written After"}, nil)

		if !errors.Is(err, service.ErrAccountErased) {
			t.Errorf("err = %v, want ErrAccountErased", err)
		}
		if n := count(t, "identity.profiles"); n != 0 {
			t.Errorf("%d identity rows survive on the tombstone", n)
		}
	})

	t.Run("a consent record", func(t *testing.T) {
		svc := service.NewIdentityService(postgres.NewIdentityRepo(appDB), masterKey, hmacKey)
		svc.SetLiveCheck(erased)

		err := svc.UpdateMarketingConsent(ctx, "gone-user", false, service.ConsentSourceUnsubscribe, "test")

		if !errors.Is(err, service.ErrAccountErased) {
			t.Errorf("err = %v, want ErrAccountErased", err)
		}
		if n := count(t, "identity.profiles"); n != 0 {
			t.Errorf("%d identity rows survive on the tombstone", n)
		}
	})

	t.Run("a sign-in country", func(t *testing.T) {
		users := postgres.NewUserRepo(&postgres.DB{Pool: adminPool})
		user := makeUser("country-race@test.com")
		if err := users.Create(ctx, user); err != nil {
			t.Fatalf("seed: %v", err)
		}
		if err := users.SoftDeleteScrub(ctx, user.ID, "deleted-"+user.ID+"@deleted.invalid",
			repository.ErasureRecord{DeletedBy: "self", Reason: "test"}); err != nil {
			t.Fatalf("tombstone: %v", err)
		}

		wasNew, _, err := postgres.NewLoginCountryRepo(appDB).UpsertAndWasNew(ctx, user.ID, "SK")

		if err != nil {
			t.Fatalf("upsert: %v", err)
		}
		if wasNew {
			t.Error("a country was recorded for an erased account")
		}
		if n := count(t, "auth.login_countries"); n != 0 {
			t.Errorf("%d country rows survive on the tombstone", n)
		}
	})

	t.Run("a live account keeps what it wrote", func(t *testing.T) {
		live := func(context.Context, string) (bool, error) { return true, nil }
		blobs := service.NewBlobService(postgres.NewBlobRepo(appDB), masterKey, hmacKey,
			service.BlobConfig{MaxBlobSize: 1 << 20, QuotaBytes: 1 << 30, MaxBlobsPerUser: 10})
		blobs.SetLiveCheck(live)
		if _, err := blobs.Upload(ctx, "live-user", []byte("mine"), "notes"); err != nil {
			t.Fatalf("upload: %v", err)
		}
		if n := count(t, "objects.blobs"); n != 1 {
			t.Errorf("%d blob rows, want the one just written", n)
		}

		users := postgres.NewUserRepo(&postgres.DB{Pool: adminPool})
		user := makeUser("country-live@test.com")
		if err := users.Create(ctx, user); err != nil {
			t.Fatalf("seed: %v", err)
		}
		wasNew, _, err := postgres.NewLoginCountryRepo(appDB).UpsertAndWasNew(ctx, user.ID, "HU")
		if err != nil || !wasNew {
			t.Errorf("a live account's country was not recorded: new=%v err=%v", wasNew, err)
		}
	})
}
