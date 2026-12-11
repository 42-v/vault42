package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
)

// MFALockoutRepo implements repository.MFALockoutRepository.
type MFALockoutRepo struct{ db *DB }

// NewMFALockoutRepo creates a new PostgreSQL-backed second-factor lockout
// repository.
func NewMFALockoutRepo(db *DB) repository.MFALockoutRepository { return &MFALockoutRepo{db: db} }

// Get returns the account's lockout row. Returns nil, nil when it has none,
// which is the state of every account that has not failed a second factor since
// it last passed one.
func (r *MFALockoutRepo) Get(ctx context.Context, userID string) (*model.MFALockout, error) {
	row := r.db.Pool.QueryRow(ctx,
		`SELECT user_id, failed_count, locked_until, reset_unlocks, updated_at
		   FROM auth.mfa_lockouts WHERE user_id=$1`, userID)
	l := &model.MFALockout{}
	err := row.Scan(&l.UserID, &l.FailedCount, &l.LockedUntil, &l.ResetUnlocks, &l.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mfa lockout: %w", err)
	}
	return l, nil
}

// RecordFailure adds one failure and applies the lock the new count has earned.
//
// One transaction, because the count and the lock derived from it are one fact.
// The upsert takes the row lock, so concurrent failures are counted one after
// another and each lockFor call sees a count no other request has also seen:
// two guesses landing together cannot both read nine and step over the lock at
// ten.
func (r *MFALockoutRepo) RecordFailure(ctx context.Context, userID string, now time.Time, lockFor func(failedCount int) time.Time) (*model.MFALockout, error) {
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("record mfa failure: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after commit

	l := &model.MFALockout{}
	if err := tx.QueryRow(ctx,
		`INSERT INTO auth.mfa_lockouts AS l (user_id, failed_count, updated_at) VALUES ($1, 1, $2)
		 ON CONFLICT (user_id) DO UPDATE SET failed_count = l.failed_count + 1, updated_at = $2
		 RETURNING user_id, failed_count, locked_until, reset_unlocks, updated_at`, userID, now).
		Scan(&l.UserID, &l.FailedCount, &l.LockedUntil, &l.ResetUnlocks, &l.UpdatedAt); err != nil {
		return nil, fmt.Errorf("record mfa failure: %w", err)
	}
	if until := lockFor(l.FailedCount); !until.IsZero() {
		if _, err := tx.Exec(ctx, `UPDATE auth.mfa_lockouts SET locked_until=$2 WHERE user_id=$1`, userID, until); err != nil {
			return nil, fmt.Errorf("record mfa failure: %w", err)
		}
		l.LockedUntil = &until
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("record mfa failure: %w", err)
	}
	return l, nil
}

// Clear removes the account's lockout row.
func (r *MFALockoutRepo) Clear(ctx context.Context, userID string) error {
	if _, err := r.db.Pool.Exec(ctx, `DELETE FROM auth.mfa_lockouts WHERE user_id=$1`, userID); err != nil {
		return fmt.Errorf("clear mfa lockout: %w", err)
	}
	return nil
}

// ResetUnlock lifts a lock on proof of the mailbox, at most maxUnlocks times
// between two successful second factors. The limit is in the statement so two
// reset links confirmed together cannot both spend the last one.
func (r *MFALockoutRepo) ResetUnlock(ctx context.Context, userID string, failedCount, maxUnlocks int) (bool, error) {
	tag, err := r.db.Pool.Exec(ctx,
		`UPDATE auth.mfa_lockouts
		    SET locked_until = NULL, failed_count = LEAST(failed_count, $2),
		        reset_unlocks = reset_unlocks + 1, updated_at = NOW()
		  WHERE user_id=$1 AND reset_unlocks < $3`, userID, failedCount, maxUnlocks)
	if err != nil {
		return false, fmt.Errorf("reset-unlock mfa lockout: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}
