package integration_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/repository/postgres"
)

// auth.erase_user_identity() is the one statement that tombstones an account,
// and both application roles hold EXECUTE on it. Until migration 046 it wrote
// only the tombstone: the escrow record and the account_erased audit row were
// separate statements in Go, so anything reaching the database as either role
// could destroy an account with no recoverable copy and no audit entry -- the
// primitive 041 revoked from vault_app as DELETE, left one function call away.
//
// This connects as the real roles with the real grants, because the suite's
// default connection is a superuser that would pass whatever the grants say.
func TestEraseUserIdentityRecordsItself(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	applyRealGrants(t, adminPool)
	owner := postgres.NewUserRepo(&postgres.DB{Pool: adminPool})

	for _, role := range []struct {
		name      string
		pool      *pgxpool.Pool
		deletedBy string
	}{
		{"vault_app", appRolePool(t, adminPool), "self"},
		{"vault_admin", adminRolePool(t, adminPool), "admin:a1"},
	} {
		t.Run(role.name+" writes escrow and audit with the tombstone", func(t *testing.T) {
			user := makeUser("alice." + role.name + "@example.com")
			if err := owner.Create(ctx, user); err != nil {
				t.Fatalf("seed user: %v", err)
			}
			escrow := &model.AccountRecovery{
				ID: randomID(), Pseudonym: "pseudonym-" + role.name, Payload: []byte("sealed-" + role.name),
			}
			tombstone := "deleted-" + user.ID + "@deleted.invalid"
			err := postgres.NewUserRepo(&postgres.DB{Pool: role.pool}).SoftDeleteScrub(ctx, user.ID, tombstone,
				repository.ErasureRecord{DeletedBy: role.deletedBy, Reason: "user_request", Escrow: escrow})
			if err != nil {
				t.Fatalf("%s cannot erase an account: %v", role.name, err)
			}

			var deleted bool
			if err := adminPool.QueryRow(ctx, `SELECT deleted FROM auth.users WHERE id=$1`, user.ID).Scan(&deleted); err != nil || !deleted {
				t.Fatalf("row not tombstoned: deleted=%v err=%v", deleted, err)
			}

			var n int
			if err := adminPool.QueryRow(ctx, `
				SELECT COUNT(*) FROM audit.audit_log
				 WHERE user_id=$1 AND event_type='account_erased' AND risk_score=75
				   AND metadata->>'deleted_by'=$2 AND metadata->>'reason'='user_request'
				   AND metadata->>'recovered'='true' AND metadata->>'email'=$3`,
				user.ID, role.deletedBy, "a***@example.com").Scan(&n); err != nil {
				t.Fatalf("count audit rows: %v", err)
			}
			if n != 1 {
				t.Errorf("account_erased audit rows written by the tombstone = %d, want 1: "+
					"%s destroyed an account and left no audit entry", n, role.name)
			}

			var pseudonym, deletedBy string
			var payload []byte
			err = adminPool.QueryRow(ctx,
				`SELECT pseudonym, payload, deleted_by FROM auth.account_recovery WHERE id=$1`, escrow.ID).
				Scan(&pseudonym, &payload, &deletedBy)
			if err != nil {
				t.Fatalf("escrow row written by the tombstone: %v -- %s destroyed an account with no recoverable copy",
					err, role.name)
			}
			if pseudonym != escrow.Pseudonym || !bytes.Equal(payload, escrow.Payload) || deletedBy != role.deletedBy {
				t.Errorf("escrow row = (%q, %q, %q), want (%q, %q, %q)",
					pseudonym, payload, deletedBy, escrow.Pseudonym, escrow.Payload, role.deletedBy)
			}
		})

		t.Run(role.name+" cannot tombstone without the record", func(t *testing.T) {
			victim := makeUser("victim." + role.name + "@example.com")
			if err := owner.Create(ctx, victim); err != nil {
				t.Fatalf("seed victim: %v", err)
			}
			tombstone := "deleted-" + victim.ID + "@deleted.invalid"

			for _, attempt := range []struct {
				name string
				sql  string
				args []any
			}{
				// The pre-046 signature: tombstone only, nothing recorded.
				{
					"two-argument function", `SELECT auth.erase_user_identity($1::uuid, $2::text)`,
					[]any{victim.ID, tombstone},
				},
				{
					"no initiator", `SELECT auth.erase_user_identity($1, $2, '', 'x', NULL, NULL, NULL)`,
					[]any{victim.ID, tombstone},
				},
				{
					"half an escrow", `SELECT auth.erase_user_identity($1, $2, 'self', 'x', $3::uuid, NULL, NULL)`,
					[]any{victim.ID, tombstone, randomID()},
				},
				{
					"raw tombstone", `UPDATE auth.users SET deleted=TRUE, deleted_at=NOW() WHERE id=$1`,
					[]any{victim.ID},
				},
				{"raw delete", `DELETE FROM auth.users WHERE id=$1`, []any{victim.ID}},
			} {
				if _, err := role.pool.Exec(ctx, attempt.sql, attempt.args...); err == nil {
					t.Errorf("%s: %s was accepted", role.name, attempt.name)
				}
			}

			var deleted bool
			if err := adminPool.QueryRow(ctx, `SELECT deleted FROM auth.users WHERE id=$1`, victim.ID).Scan(&deleted); err != nil {
				t.Fatalf("victim row: %v -- an unrecorded path removed it", err)
			}
			if deleted {
				t.Error("victim was tombstoned by a path that wrote no audit row")
			}
		})
	}
}
