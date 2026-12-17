package cli

import (
	"context"
	"errors"
	"testing"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/model"
)

// V42C-20. add-client, revoke-all-sessions and rotate-admin-token changed the
// deployment and wrote no audit row. Each now writes the row the admin
// gateway writes for the same action, with actor "cli", and a row that cannot
// be written makes the command fail.
func TestCLIStateChangingCommandsWriteAnAuditRow(t *testing.T) {
	cases := []struct {
		command string
		event   string
		setup   func(*mockClientRepo, *mockRefreshTokenRepo)
	}{
		{"add-client", audit.AdminClientCreate, func(cl *mockClientRepo, _ *mockRefreshTokenRepo) {
			cl.CreateFn = func(context.Context, *model.Client) error { return nil }
		}},
		{"revoke-all-sessions", audit.AdminSessionRevoke, func(_ *mockClientRepo, tk *mockRefreshTokenRepo) {
			tk.RevokeAllFn = func(context.Context) error { return nil }
		}},
		{"rotate-admin-token", audit.AdminAction, func(*mockClientRepo, *mockRefreshTokenRepo) {}},
	}
	for _, tc := range cases {
		for _, refuse := range []bool{false, true} {
			firstBootSink(t)
			c, clients, _, tokens, admin, token := setupAuthenticatedCLI(t)
			admin.SetFn = func(context.Context, string, string) error { return nil }
			tc.setup(clients, tokens)
			var rows []*model.AuditEntry
			c.audit = &mockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
				if refuse {
					return errors.New("audit store refused the row")
				}
				rows = append(rows, e)
				return nil
			}}
			args := []string{"vault", tc.command, "--admin-token", token}
			if tc.command == "add-client" {
				args = append(args, "--name", "frontend", "--role", "frontend", "--scopes", "user:read")
			}
			_ = captureStdout(t, func() { c.Run(context.Background(), args) })

			if refuse {
				if !c.Failed() {
					t.Errorf("%s: the audit row was refused and the command still reported success", tc.command)
				}
				continue
			}
			if c.Failed() {
				t.Errorf("%s: failed with the audit store accepting rows", tc.command)
			}
			if len(rows) != 1 || rows[0].EventType != tc.event || rows[0].Metadata["actor"] != "cli" {
				t.Errorf("%s: rows = %+v, want one %s with actor cli", tc.command, rows, tc.event)
			}
		}
	}
}

func TestRecordActionWithoutAnAuditRepositoryFails(t *testing.T) {
	c := &CLI{}
	if err := c.recordAction(context.Background(), audit.AdminAction, "", map[string]interface{}{}); err == nil {
		t.Fatal("recordAction with no repository reported success")
	}
}
