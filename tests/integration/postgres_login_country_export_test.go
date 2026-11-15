package integration_test

import (
	"context"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/repository/postgres"
)

// The data export reads this table back as the application role. A missing grant would
// fail every export with a 500, and the integration suite cannot see grants on its own,
// hence the real role here. Another account's rows must stay out of the answer.
func TestLoginCountriesReadBackUnderVaultApp(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	applyRealGrants(t, adminPool)
	ctx := context.Background()

	seedUsers := postgres.NewUserRepo(&postgres.DB{Pool: adminPool})
	subject, other := makeUser("countries-subject@test.com"), makeUser("countries-other@test.com")
	if err := seedUsers.Create(ctx, subject); err != nil {
		t.Fatalf("seed subject: %v", err)
	}
	if err := seedUsers.Create(ctx, other); err != nil {
		t.Fatalf("seed other: %v", err)
	}

	repo := postgres.NewLoginCountryRepo(&postgres.DB{Pool: appRolePool(t, adminPool)})
	for _, seed := range []struct {
		userID, code string
	}{{subject.ID, "SK"}, {subject.ID, "HU"}, {other.ID, "DE"}} {
		if _, _, err := repo.UpsertAndWasNew(ctx, seed.userID, seed.code); err != nil {
			t.Fatalf("record %s: %v", seed.code, err)
		}
	}
	// Ordered by first sighting, so the two rows need different times to prove it.
	if _, err := adminPool.Exec(ctx,
		`UPDATE auth.login_countries SET first_seen_at = $1 WHERE user_id = $2 AND country_code = 'SK'`,
		time.Now().Add(-48*time.Hour), subject.ID); err != nil {
		t.Fatalf("backdate: %v", err)
	}

	got, err := repo.ListByUser(ctx, subject.ID)
	if err != nil {
		t.Fatalf("ListByUser as vault_app: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d countries, want the subject's 2 and not the other account's", len(got))
	}
	if got[0].CountryCode != "SK" || got[1].CountryCode != "HU" {
		t.Errorf("order = %s, %s; want SK (oldest) then HU", got[0].CountryCode, got[1].CountryCode)
	}
	if got[0].FirstSeenAt.IsZero() {
		t.Error("first_seen_at did not come back, and the export reports when a country was first seen")
	}

	none, err := repo.ListByUser(ctx, randomID())
	if err != nil {
		t.Fatalf("ListByUser with no rows: %v", err)
	}
	if len(none) != 0 {
		t.Errorf("an account with no sightings got %d rows", len(none))
	}
}
