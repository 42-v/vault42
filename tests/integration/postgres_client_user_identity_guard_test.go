package integration_test

// Migration 047, under the roles the services connect as.
//
// 023 guards the scopes of a client row. Two other columns carried authority
// and nothing looked at them. POST /client/token signs sub = auth.clients.id and
// roles = [auth.clients.role], so a statement reaching the database as vault_app
// could insert a client whose id was an existing user's id and whose role was
// super_admin, and a client-credentials grant then produced a vault-signed token
// for that user. On auth.users the same role could not UPDATE roles (015, 044)
// and could INSERT a user holding any.
//
// Like the 023 tests, these run against the real roles with the real grants.

import (
	"context"
	"strings"
	"testing"

	"github.com/42-v/vault42/internal/repository/postgres"
)

func refusedWith(err error, fragment string) bool {
	return err != nil && strings.Contains(err.Error(), fragment)
}

func TestAClientRowCannotTakeAUsersIDOrAPrivilegedRole(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	applyRealGrants(t, adminPool)
	appPool := appRolePool(t, adminPool)
	gatewayPool := adminRolePool(t, adminPool)
	app := postgres.NewClientRepo(&postgres.DB{Pool: appPool})
	gateway := postgres.NewClientRepo(&postgres.DB{Pool: gatewayPool})
	appUsers := postgres.NewUserRepo(&postgres.DB{Pool: appPool})

	victim := makeUser("identity-guard-victim@example.com")
	if err := appUsers.Create(ctx, victim); err != nil {
		t.Fatalf("register the victim as vault_app, which is how registration runs: %v", err)
	}

	// The attack as it was run: the row 023 let through because its scopes are
	// ordinary, with the id of a real user.
	t.Run("the application role cannot insert a client with a user's id", func(t *testing.T) {
		c := clientWithScopes("shadow-of-victim", []string{"read", "write"})
		c.ID = victim.ID
		if err := app.Create(ctx, c); !refusedWith(err, "client id denied") {
			t.Fatalf("vault_app wrote a client row whose id is a user's id: err = %v.\n"+
				"POST /client/token signs sub from that column.", err)
		}
	})

	// The collision is wrong whoever writes it, so the admin plane is refused too.
	t.Run("the admin plane cannot either", func(t *testing.T) {
		c := clientWithScopes("shadow-of-victim-gw", []string{"read"})
		c.ID = victim.ID
		if err := gateway.Create(ctx, c); !refusedWith(err, "client id denied") {
			t.Fatalf("vault_admin wrote a client row whose id is a user's id: err = %v", err)
		}
	})

	t.Run("a user cannot be created with a client's id", func(t *testing.T) {
		c := clientWithScopes("identity-guard-existing", []string{"user:read"})
		if err := app.Create(ctx, c); err != nil {
			t.Fatalf("seed an ordinary client: %v", err)
		}
		u := makeUser("identity-guard-reverse@example.com")
		u.ID = c.ID
		if err := appUsers.Create(ctx, u); !refusedWith(err, "user id denied") {
			t.Fatalf("a user row took the id of a client: err = %v", err)
		}
	})

	for _, role := range []string{"super_admin", "admin", "Admin", " SUPER_ADMIN "} {
		t.Run("no writer can give a client the role "+strings.TrimSpace(role), func(t *testing.T) {
			for name, repo := range map[string]*postgres.ClientRepo{"vault_app": app, "vault_admin": gateway} {
				c := clientWithScopes("reserved-"+name+"-"+randomID()[:8], []string{"user:read"})
				c.Role = role
				if err := repo.Create(ctx, c); !refusedWith(err, "client role denied") {
					t.Errorf("%s wrote a client row with role %q: err = %v", name, role, err)
				}
			}
		})
	}

	t.Run("the application role is held to the client role list", func(t *testing.T) {
		for _, role := range []string{"service", "frontend"} {
			c := clientWithScopes("listed-"+role, []string{"user:read"})
			c.Role = role
			if err := app.Create(ctx, c); err != nil {
				t.Errorf("vault_app can no longer seed a client with role %q: %v", role, err)
			}
		}
		c := clientWithScopes("unlisted-role", []string{"user:read"})
		c.Role = "operator"
		if err := app.Create(ctx, c); !refusedWith(err, "client role denied") {
			t.Fatalf("vault_app wrote a client row with a role outside auth.client_roles(): err = %v", err)
		}
	})

	// Rows that predate the migration are not rewritten by it, and must stay
	// operable: revoking a client is the containment action for a stolen secret.
	t.Run("a legacy row with an unlisted role can still be rotated and revoked", func(t *testing.T) {
		c := clientWithScopes("legacy-role", []string{"user:read"})
		if _, err := adminPool.Exec(ctx, `ALTER TABLE auth.clients DISABLE TRIGGER clients_identity_guard`); err != nil {
			t.Fatalf("disable trigger to plant a pre-047 row: %v", err)
		}
		c.Role = "super_admin"
		err := gateway.Create(ctx, c)
		if _, enableErr := adminPool.Exec(ctx, `ALTER TABLE auth.clients ENABLE TRIGGER clients_identity_guard`); enableErr != nil {
			t.Fatalf("re-enable trigger: %v", enableErr)
		}
		if err != nil {
			t.Fatalf("plant legacy row: %v", err)
		}

		c.SecretHash = "$argon2id$v=19$m=47104,t=1,p=1$c2VjcmV0$rotated"
		if err := gateway.Update(ctx, c); err != nil {
			t.Errorf("the admin plane cannot rotate the secret of a legacy client: %v", err)
		}
		if err := gateway.Deactivate(ctx, c.ID); err != nil {
			t.Errorf("the admin plane cannot revoke a legacy client: %v", err)
		}
	})
}

func TestTheApplicationRoleCannotCreateAUserHoldingRoles(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	applyRealGrants(t, adminPool)
	app := postgres.NewUserRepo(&postgres.DB{Pool: appRolePool(t, adminPool)})
	gateway := postgres.NewUserRepo(&postgres.DB{Pool: adminRolePool(t, adminPool)})

	t.Run("registration, which inserts no roles, still works", func(t *testing.T) {
		if err := app.Create(ctx, makeUser("roles-guard-plain@example.com")); err != nil {
			t.Fatalf("vault_app can no longer create an ordinary user, so registration is dead: %v", err)
		}
		u := makeUser("roles-guard-default@example.com")
		u.Roles = []string{"user"}
		if err := app.Create(ctx, u); err != nil {
			t.Fatalf("vault_app cannot create a user holding only the default role: %v", err)
		}
	})

	for _, roles := range [][]string{
		{"operator"},
		{"user", "operator"},
		{"user", "admin", "operator", "super_admin"},
	} {
		t.Run("the application role cannot insert roles "+strings.Join(roles, ","), func(t *testing.T) {
			u := makeUser("roles-guard-" + randomID()[:8] + "@example.com")
			u.Roles = roles
			if err := app.Create(ctx, u); !refusedWith(err, "user roles denied") {
				t.Fatalf("vault_app created a user holding %v: err = %v.\n"+
					"044 keeps UPDATE (roles) from this role; INSERT wrote the same column.", roles, err)
			}
		})
	}

	// POST /admin/users/import is the writer for roles and runs as vault_admin.
	t.Run("the admin plane may still import a user with roles", func(t *testing.T) {
		u := makeUser("roles-guard-import@example.com")
		u.Roles = []string{"user", "operator"}
		if err := gateway.CreateImported(ctx, u); err != nil {
			t.Fatalf("vault_admin cannot import a user with roles: %v", err)
		}
		got, err := gateway.GetByID(ctx, u.ID)
		if err != nil || got == nil || len(got.Roles) != 2 {
			t.Fatalf("imported roles were not stored: user=%+v err=%v", got, err)
		}
	})
}
