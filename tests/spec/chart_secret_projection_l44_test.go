package spec_test

import (
	"path/filepath"
	"strings"
	"testing"
)

// L-44 / R2-SUP-1: the chart mounted the whole credentials Secret into the
// internet-facing vault pod, so a file read there handed over the migration
// role's password (a superuser) and, with the admin gateway on, vault_admin's.
// The serving container now projects only the keys its env names, and the
// migration password lives only in the migrate init container.
func TestVaultPodHoldsNoMigrationOrAdminPassword_L44(t *testing.T) {
	agw := []string{
		"--set", "adminGateway.enabled=true",
		"--set", "adminGateway.hostNetwork=true",
		"--set", "adminGateway.tls.secretName=admin-tls",
	}
	cases := map[string][]string{
		"default":               nil,
		"admin gateway enabled": agw,
		"autoMigrate off":       {"--set", "autoMigrate=false"},
	}
	for _, f := range []string{"values-bridge.yaml", "values-dev.yaml", "values-embedded.yaml", "values-honeypot.yaml", "values-local.yaml"} {
		cases[f] = []string{"-f", filepath.Join("charts", "vault", f)}
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			docs := renderAdminGateway(t, extra...)
			dep := vaultServingDeployment(t, docs)
			spec := mapAt(mapAt(mapAt(dep, "spec"), "template"), "spec")

			serving := namedItem(t, spec["containers"], "vault-auth")
			if v := envValue(serving, "DB_MIG_PASSWORD_FILE"); v != "" {
				t.Errorf("serving container names DB_MIG_PASSWORD_FILE=%q", v)
			}
			if v := envValue(serving, "DB_ADMIN_PASSWORD_FILE"); v != "" {
				t.Errorf("serving container names DB_ADMIN_PASSWORD_FILE=%q", v)
			}

			secrets := namedItem(t, spec["volumes"], "secrets")
			keys := projectedKeys(t, secrets)
			if len(keys) == 0 {
				t.Fatal("the serving container's secrets volume projects no items: it mounts the whole Secret")
			}
			for _, k := range keys {
				if k == "db-mig-password" || k == "db-admin-password" {
					t.Errorf("serving container's secrets volume projects %q", k)
				}
			}
			for _, want := range []string{"master-key", "db-app-password", "hmac-secret"} {
				if !contains(keys, want) {
					t.Errorf("serving container's secrets volume lacks %q (have %v)", want, keys)
				}
			}

			autoMigrate := name != "autoMigrate off"
			inits, _ := spec["initContainers"].([]any)
			if !autoMigrate {
				if len(inits) != 0 {
					t.Errorf("autoMigrate=false still renders init containers")
				}
				return
			}
			if envValue(serving, "VAULT_AUTO_MIGRATE") != "false" {
				t.Error("the serving container would still migrate (and needs the migration password)")
			}
			mig := namedItem(t, inits, "migrate")
			if envValue(mig, "VAULT_MIGRATE_ONLY") != "true" || !strings.HasSuffix(envValue(mig, "DB_MIG_PASSWORD_FILE"), "/db-mig-password") {
				t.Errorf("migrate init container is not wired: %v", mig["env"])
			}
			if !contains(projectedKeys(t, namedItem(t, spec["volumes"], "migrate-secrets")), "db-mig-password") {
				t.Error("migrate init container does not get db-mig-password")
			}
		})
	}
}

// The admin gateway projects only what it names, too.
func TestAdminGatewayProjectsOnlyItsOwnKeys_L44(t *testing.T) {
	docs := renderAdminGateway(t, "--set", "adminGateway.enabled=true",
		"--set", "adminGateway.hostNetwork=true", "--set", "adminGateway.tls.secretName=admin-tls")
	spec := mapAt(mapAt(mapAt(adminGatewayDeployment(t, docs), "spec"), "template"), "spec")
	keys := projectedKeys(t, namedItem(t, spec["volumes"], "secrets"))
	for _, k := range keys {
		switch k {
		case "master-key", "hmac-secret", "db-admin-password", "db-mig-password":
		default:
			t.Errorf("admin gateway projects %q, which it does not read", k)
		}
	}
	if len(keys) != 4 {
		t.Errorf("admin gateway projects %v, want its four keys", keys)
	}
}

func vaultServingDeployment(t *testing.T, docs []map[string]any) map[string]any {
	t.Helper()
	for _, doc := range docs {
		if kind, _ := doc["kind"].(string); kind != "Deployment" {
			continue
		}
		labels := mapAt(mapAt(mapAt(mapAt(doc, "spec"), "template"), "metadata"), "labels")
		if c, _ := labels["app.kubernetes.io/component"].(string); c == "vault" {
			return doc
		}
	}
	t.Fatal("no vault Deployment rendered")
	return nil
}

func namedItem(t *testing.T, list any, name string) map[string]any {
	t.Helper()
	items, _ := list.([]any)
	for _, raw := range items {
		m, _ := raw.(map[string]any)
		if n, _ := m["name"].(string); n == name {
			return m
		}
	}
	t.Fatalf("no item named %q", name)
	return nil
}

func projectedKeys(t *testing.T, volume map[string]any) []string {
	t.Helper()
	items, _ := mapAt(volume, "secret")["items"].([]any)
	out := make([]string, 0, len(items))
	for _, raw := range items {
		m, _ := raw.(map[string]any)
		k, _ := m["key"].(string)
		out = append(out, k)
	}
	return out
}
