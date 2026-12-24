package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/42-v/vault42/internal/model"
)

// RevocationFeedRepo implements repository.RevocationFeedRepository using
// PostgreSQL. It reads what the account gate reads: 048's stamp, 051's
// fleet-wide row, and the tombstone of an erased account.
type RevocationFeedRepo struct {
	db *DB
}

// NewRevocationFeedRepo creates a new PostgreSQL-backed revocation feed.
func NewRevocationFeedRepo(db *DB) *RevocationFeedRepo {
	return &RevocationFeedRepo{db: db}
}

// ListRevoked returns the accounts whose tokens were ended within window.
//
// An erasure does not write sessions_valid_after, so deleted_at stands in for
// it, rounded up to the next whole second as 048's trigger rounds. All times
// are the database's clock.
func (r *RevocationFeedRepo) ListRevoked(ctx context.Context, window time.Duration, after string, limit int) (*model.RevocationPage, error) {
	page := &model.RevocationPage{}
	if err := r.db.Pool.QueryRow(ctx,
		`SELECT now(), (SELECT valid_after FROM auth.global_session_epoch WHERE singleton)`,
	).Scan(&page.AsOf, &page.AllBefore); err != nil {
		return nil, fmt.Errorf("read global session epoch: %w", err)
	}

	rows, err := r.db.Pool.Query(ctx, `
		SELECT id, GREATEST(sessions_valid_after, date_trunc('second', deleted_at) + interval '1 second')
		  FROM auth.users
		 WHERE (sessions_valid_after > now() - make_interval(secs => $1)
		        OR deleted_at > now() - make_interval(secs => $1))
		   AND ($2::uuid IS NULL OR id > $2::uuid)
		 ORDER BY id
		 LIMIT $3`, window.Seconds(), nullStr(after), limit)
	if err != nil {
		return nil, fmt.Errorf("list revoked subjects: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var s model.RevokedSubject
		if err := rows.Scan(&s.UserID, &s.ValidAfter); err != nil {
			return nil, fmt.Errorf("scan revoked subject: %w", err)
		}
		page.Subjects = append(page.Subjects, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list revoked subjects: %w", err)
	}
	return page, nil
}
