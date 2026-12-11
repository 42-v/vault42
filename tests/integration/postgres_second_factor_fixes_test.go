package integration_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository/postgres"
)

// R2-WAN-4: two backup-code regenerations in parallel left twenty valid codes.
// Regeneration was "invalidate the old set, then insert ten", two statements
// with nothing between them and the other request's two. ReplaceAllForUser
// runs both in one transaction under a per-user advisory lock, so whichever
// request commits last is the only one whose codes work.
func TestBackupCodes_ReplaceAllForUser_ParallelRegenerationLeavesOneSet(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()

	db := &postgres.DB{Pool: pool}
	repo := postgres.NewBackupCodeRepo(db)
	ctx := context.Background()

	user := makeUser("backup-race@test.com")
	if err := postgres.NewUserRepo(db).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	other := makeUser("backup-race-other@test.com")
	if err := postgres.NewUserRepo(db).Create(ctx, other); err != nil {
		t.Fatalf("create user: %v", err)
	}
	set := func(uid string) []*model.BackupCode {
		now := time.Now().UTC()
		codes := make([]*model.BackupCode, 10)
		for i := range codes {
			codes[i] = &model.BackupCode{ID: randomID(), UserID: uid, CodeHash: "hash-" + randomID(), CreatedAt: now}
		}
		return codes
	}
	if err := repo.ReplaceAllForUser(ctx, other.ID, set(other.ID)); err != nil {
		t.Fatalf("seed the other user's set: %v", err)
	}

	const parallel = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, parallel)
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- repo.ReplaceAllForUser(ctx, user.ID, set(user.ID))
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("ReplaceAllForUser: %v", err)
		}
	}

	unused, err := repo.ListUnusedByUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListUnusedByUser: %v", err)
	}
	if len(unused) != 10 {
		t.Fatalf("%d parallel regenerations left %d valid codes, want 10", parallel, len(unused))
	}
	// The lock is per user: another account's set is untouched.
	if theirs, _ := repo.ListUnusedByUser(ctx, other.ID); len(theirs) != 10 {
		t.Fatalf("another user's codes were disturbed: %d left", len(theirs))
	}
}

// AUTH-2: the count behind the durable second-factor lock has to be exact
// under concurrency. An attacker who sends guesses in parallel must not get
// more of them than one who sends them in turn, which is what a
// read-then-write counter would allow.
func TestMFALockoutRepo_CountsParallelFailuresAndBoundsResetUnlocks(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()

	db := &postgres.DB{Pool: pool}
	repo := postgres.NewMFALockoutRepo(db)
	ctx := context.Background()

	user := makeUser("mfa-lockout@test.com")
	if err := postgres.NewUserRepo(db).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if row, err := repo.Get(ctx, user.ID); err != nil || row != nil {
		t.Fatalf("a user with no failures should have no row: row=%+v err=%v", row, err)
	}

	now := time.Now().UTC()
	lockAtTen := func(n int) time.Time {
		if n%10 == 0 {
			return now.Add(15 * time.Minute)
		}
		return time.Time{}
	}
	const parallel = 30
	var wg sync.WaitGroup
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := repo.RecordFailure(ctx, user.ID, now, lockAtTen); err != nil {
				t.Errorf("RecordFailure: %v", err)
			}
		}()
	}
	wg.Wait()

	row, err := repo.Get(ctx, user.ID)
	if err != nil || row == nil {
		t.Fatalf("Get: row=%+v err=%v", row, err)
	}
	if row.FailedCount != parallel {
		t.Fatalf("%d parallel failures were counted as %d", parallel, row.FailedCount)
	}
	if row.LockedUntil == nil || !row.LockedUntil.After(now) {
		t.Fatalf("crossing a step did not lock: %+v", row)
	}

	// A reset link lifts the lock a bounded number of times.
	for i := 1; i <= 2; i++ {
		ok, err := repo.ResetUnlock(ctx, user.ID, 20, 2)
		if err != nil || !ok {
			t.Fatalf("unlock %d: ok=%v err=%v", i, ok, err)
		}
	}
	if ok, err := repo.ResetUnlock(ctx, user.ID, 20, 2); err != nil || ok {
		t.Fatalf("a third unlock was granted past a limit of 2: ok=%v err=%v", ok, err)
	}
	row, _ = repo.Get(ctx, user.ID)
	if row.FailedCount != 20 || row.LockedUntil != nil || row.ResetUnlocks != 2 {
		t.Fatalf("after two unlocks want count 20, no lock, 2 unlocks; got %+v", row)
	}

	if err := repo.Clear(ctx, user.ID); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if row, _ := repo.Get(ctx, user.ID); row != nil {
		t.Fatalf("Clear left the row: %+v", row)
	}
}

// Only a setup that was never confirmed is discarded on logout or a password
// change. The same call must leave an enrolled authenticator alone.
func TestTOTPRepo_DeleteUnverifiedLeavesAnEnrolledSecret(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()

	db := &postgres.DB{Pool: pool}
	repo := postgres.NewTOTPRepo(db)
	ctx := context.Background()

	pending := makeUser("totp-pending@test.com")
	enrolled := makeUser("totp-enrolled@test.com")
	for _, u := range []*model.User{pending, enrolled} {
		if err := postgres.NewUserRepo(db).Create(ctx, u); err != nil {
			t.Fatalf("create user: %v", err)
		}
		if err := repo.Create(ctx, &model.TOTPSecret{ID: randomID(), UserID: u.ID, SecretEnc: "enc", CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatalf("seed totp: %v", err)
		}
	}
	row, err := repo.GetByUserID(ctx, enrolled.ID)
	if err != nil || row == nil {
		t.Fatalf("GetByUserID: %v", err)
	}
	if err := repo.MarkVerified(ctx, row.ID); err != nil {
		t.Fatalf("MarkVerified: %v", err)
	}

	for _, u := range []*model.User{pending, enrolled} {
		if err := repo.DeleteUnverifiedByUserID(ctx, u.ID); err != nil {
			t.Fatalf("DeleteUnverifiedByUserID: %v", err)
		}
	}
	if got, _ := repo.GetByUserID(ctx, pending.ID); got != nil {
		t.Fatal("the unconfirmed setup survived")
	}
	if got, _ := repo.GetByUserID(ctx, enrolled.ID); got == nil || !got.Verified {
		t.Fatal("an enrolled authenticator was deleted")
	}
}
