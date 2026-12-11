package main

import (
	"strings"
	"testing"
	"time"
)

// L-44: the chart's migrate init container runs the binary with
// VAULT_MIGRATE_ONLY=true. In the production profile (auto-migrate off by
// default) it must still apply the migrations, then exit 0 without serving, so
// the serving container never needs the migration role's password. It is
// given only DB_MIG_PASSWORD_FILE, as the chart's init container is.
func TestMigrateOnlyAppliesMigrationsAndExits_L44(t *testing.T) {
	names := migrationNames(t)
	applied := make([][][]byte, 0, len(names))
	for _, name := range names {
		applied = append(applied, textRow(name))
	}
	stub := startPGStub(t,
		adminTokenRule("$argon2id$already-provisioned"),
		pgRule{
			match: "SELECT version FROM public.schema_migrations",
			cols:  textColumns("version"),
			rows:  applied,
		},
	)
	addr := freeAddr(t)
	env := bootEnv(t, stub, addr)
	env["VAULT_MIGRATE_ONLY"] = "true"
	// The init container is handed the migration password and nothing else.
	for _, k := range []string{"DB_APP_PASSWORD_FILE", "HMAC_SECRET_FILE", "VAULT_PEPPER_FILE", "MASTER_KEY_FILE"} {
		delete(env, k)
	}

	p := startVault(t, vaultRun{env: env, dir: repoRoot(t)})
	res := p.wait(t, 60*time.Second)

	requireExit(t, res, 0, "VAULT_MIGRATE_ONLY: migrations applied, exiting")
	if !strings.Contains(res.stderr, "Migrations complete") {
		t.Fatalf("migrations did not run:\n%s", res.stderr)
	}
	if !stub.sawQuery("CREATE TABLE IF NOT EXISTS public.schema_migrations") {
		t.Fatalf("migration runner never ran; queries seen: %v", stub.queries())
	}
	if strings.Contains(res.stderr, "Starting") || strings.Contains(res.stderr, "listening") {
		t.Fatalf("a migrate-only run started serving:\n%s", res.stderr)
	}
}
