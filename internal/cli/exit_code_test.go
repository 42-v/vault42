package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/42-v/vault42/internal/model"
)

// A recognized command that failed has to exit non-zero.
//
// Run's bool answers "was this a CLI invocation", which cmd/vault turned
// straight into a bare return -- so every error the CLI printed left the process
// exiting 0. The message reached the operator; the exit status did not.
//
// That is worst where nothing reads stderr. `vault seed` is the documented way
// to seed declaratively from an init container, and an init container gates on
// the exit status: it saw success while nothing had been seeded, and the
// workload came up against an empty database. The same held for every other
// subcommand, so this is not a seed-specific fix.

func TestFailed_IsFalseUntilACommandFails(t *testing.T) {
	c := &CLI{}
	if c.Failed() {
		t.Fatal("a CLI that has run nothing reports failure")
	}
}

func TestFail_MarksFailureAndStaysRecognized(t *testing.T) {
	c := &CLI{}
	// Recognized is the question Run's bool answers, and the answer is still
	// yes: `vault seed --file missing` is a seed invocation that failed, not an
	// unrecognized argument that should fall through to booting the server.
	if got := c.fail("ERROR: %v\n", os.ErrNotExist); !got {
		t.Error("fail reported the command unrecognized; cmd/vault would fall through to boot")
	}
	if !c.Failed() {
		t.Error("fail did not mark the command failed, so the process still exits 0")
	}
}

// The seed path end to end, because it is the one an init container gates on.
func TestRunSeed_MissingFileIsAFailure(t *testing.T) {
	c := &CLI{}
	if got := c.runSeed(context.Background(), []string{
		"vault", "seed", "--file",
		filepath.Join(t.TempDir(), "does-not-exist.json"),
	}); !got {
		t.Fatal("runSeed reported the command unrecognized")
	}
	if !c.Failed() {
		t.Error("a seed against a file that does not exist exited 0. An init container " +
			"gating on the status sees success and the workload starts against an " +
			"unseeded database.")
	}
}

func TestRunSeed_NoFileFlagIsAFailure(t *testing.T) {
	c := &CLI{}
	if got := c.runSeed(context.Background(), []string{"vault", "seed"}); !got {
		t.Fatal("runSeed reported the command unrecognized")
	}
	if !c.Failed() {
		t.Error("a usage error exited 0")
	}
}

// Run's bool says a command was recognized, and only Failed decides the exit code, so this
// is what an init container or a cron job actually sees. Most command tests only assert the
// bool, which a command answers the same whether it worked or not. A fresh CLI per case,
// because failed is sticky and a shared one pins only the first row.
func TestCommandsReportFailureThroughTheExitCode(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("db down")

	failing := []struct {
		name string
		run  func(c *CLI, clients *mockClientRepo, tokens *mockRefreshTokenRepo, admin *mockAdminConfigRepo) bool
	}{
		{"list-clients, store down", func(c *CLI, clients *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			clients.ListFn = func(context.Context) ([]*model.Client, error) { return nil, boom }
			return c.listClients(ctx)
		}},
		{"revoke-client, retired", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.revokeClient(ctx, nil)
		}},
		{"rotate-client-secret, retired", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.rotateClientSecret(ctx, nil)
		}},
		{"lock-user, retired", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.lockUser(ctx, nil)
		}},
		{"unlock-user, retired", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.unlockUser(ctx, nil)
		}},
		{"cleanup-audit, retired", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.cleanupAudit(ctx, nil)
		}},
		{"revoke-all-sessions, store down", func(c *CLI, _ *mockClientRepo, tokens *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			tokens.RevokeAllFn = func(context.Context) error { return boom }
			return c.revokeAllSessions(ctx)
		}},
		{"rotate-admin-token, store down", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, admin *mockAdminConfigRepo) bool {
			admin.SetFn = func(context.Context, string, string) error { return boom }
			return c.rotateAdminToken(ctx)
		}},
		{"rotate-jwks, no output path", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.rotateJWKS(nil)
		}},
		{"rotate-jwks, unwritable path", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.rotateJWKS([]string{"--output", filepath.Join(t.TempDir(), "no-such-dir", "key.pem")})
		}},
		{"cleanup-recovery, no retention", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.cleanupRecovery(ctx, nil)
		}},
		{"cleanup-recovery, bad retention", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.cleanupRecovery(ctx, []string{"--retention-days", "0"})
		}},
		{"export-audit, bad date", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.exportAudit(ctx, []string{"--since", "yesterday"})
		}},
		{"export-audit, bad limit", func(c *CLI, _ *mockClientRepo, _ *mockRefreshTokenRepo, _ *mockAdminConfigRepo) bool {
			return c.exportAudit(ctx, []string{"--limit", "0"})
		}},
	}
	for _, tt := range failing {
		t.Run(tt.name, func(t *testing.T) {
			firstBootSink(t)
			c, clients, _, tokens, admin := newTestCLI()
			if !tt.run(c, clients, tokens, admin) {
				t.Fatal("reported the command unrecognized, so cmd/vault would fall through to boot")
			}
			if !c.Failed() {
				t.Error("the command failed and the process would still exit 0")
			}
		})
	}

	// The other direction: a command that worked must not fail the Job that ran it.
	working := []struct {
		name string
		run  func(c *CLI) bool
	}{
		{"list-clients", func(c *CLI) bool { return c.listClients(ctx) }},
		{"revoke-all-sessions", func(c *CLI) bool { return c.revokeAllSessions(ctx) }},
		{"rotate-admin-token", func(c *CLI) bool { return c.rotateAdminToken(ctx) }},
		{"rotate-jwks", func(c *CLI) bool {
			return c.rotateJWKS([]string{"--output", filepath.Join(t.TempDir(), "key.pem")})
		}},
		{"export-audit", func(c *CLI) bool { return c.exportAudit(ctx, nil) }},
	}
	for _, tt := range working {
		t.Run(tt.name+" succeeds", func(t *testing.T) {
			firstBootSink(t)
			c, _, _, _, _ := newTestCLI()
			if !tt.run(c) {
				t.Fatal("reported the command unrecognized")
			}
			if c.Failed() {
				t.Error("the command worked and the process would still exit 1")
			}
		})
	}
}
