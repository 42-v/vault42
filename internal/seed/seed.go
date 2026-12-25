// Package seed provides declarative database seeding from JSON files.
// It creates clients and users idempotently — existing entries (matched by
// name for clients, email for users) are skipped. Activated via the
// VAULT_SEED_FILE env var (startup) or the "vault seed" CLI command.
package seed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/firstboot"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/rbac"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/sanitize"
)

// File is the top-level structure of a seed JSON file.
// See seed.example.json in the repository root for the expected format.
type File struct {
	Clients []ClientSeed `json:"clients"`
	Users   []UserSeed   `json:"users"`
	Admins  []AdminSeed  `json:"admins,omitempty"`
}

// AdminSeed defines an admin gateway user to create. Password must be at least
// 15 characters. Role must be one of the admin tiers rbac.IsValidRole accepts,
// which are the roles auth.admin_roles holds and nothing else. The end-user role
// names a JWT can carry are a separate vocabulary and are not valid here even
// where the two spell a name the same way.
type AdminSeed struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// ClientSeed defines a service client to create.
type ClientSeed struct {
	Name         string   `json:"name"`
	Role         string   `json:"role"`
	Scopes       []string `json:"scopes"`
	RedirectURIs []string `json:"redirect_uris"`
}

// UserSeed defines a user to create. EmailVerified defaults to true when
// omitted (dev convenience). Locale defaults to "en". Password must be at
// least 15 characters (NIST SP 800-63B).
//
// Roles is the JWT "roles" claim baked into the access token at login.
// The validator REJECTS the admin-tier role names ("admin", "super_admin")
// here — those are reserved for the AdminUser table (admins seed array)
// and reachable only through the admin gateway. Other strings are passed
// through verbatim and become role claims (e.g. "viewer", "operator").
// Empty roles default to ["user"] at JWT issuance time.
type UserSeed struct {
	Email         string   `json:"email"`
	Password      string   `json:"password"`
	DisplayName   string   `json:"display_name"`
	Locale        string   `json:"locale"`
	EmailVerified *bool    `json:"email_verified"`
	Roles         []string `json:"roles,omitempty"`
}

// ReservedAdminRoles are role names the User table is forbidden from granting.
// Only the AdminUser table (the admins seed array) may hold these, and the
// auth/login JWT issuer strips them from user.Roles in case a row was written
// directly by SQL.
//
// This deliberately does NOT mirror rbac.ValidRoles, and that difference is the
// thing to understand before editing it.
//
// vault42 carries two role vocabularies that overlap by name:
//
//   - rbac.ValidRoles, the admin-plane tiers {viewer, operator, super_admin},
//     which govern auth.admin_users.role and reach only the admin gateway.
//   - auth.app_roles, the end-user roles a JWT carries. Migration 005 seeds
//     'user', 'viewer' and 'operator' there as reserved core roles.
//
// So 'viewer' and 'operator' are legitimate names for an ordinary user to hold.
// Adding them here would strip them from every user JWT that carries them and
// break whatever a relying party does with them. That is an outage, not a
// hardening, which is why the obvious-looking symmetry is not applied.
//
// 'admin' is listed although rbac defines no such tier. It is harmless and
// predates the current vocabulary, but it is why this list cannot be read as an
// inventory of real roles.
//
// The residual risk is ambiguity rather than escalation: a relying party seeing
// roles ["operator"] cannot tell which vocabulary it came from. In practice it
// can only be the app role, because an admin tier never reaches a user JWT.
// Admin authorization runs off auth.admin_users.role through a session token and
// never off this claim. Resolving the ambiguity means renaming one vocabulary,
// which is a data migration against deployed installs.
//
// TestReservedAdminRolesDecisionIsRevisitedWhenATierIsAdded holds the
// relationship, so a new admin tier forces a decision here rather than silently
// becoming grantable to users.
//
// The keys are lowercase and unspaced because IsReservedAdminRole is the only
// thing that may read this map. Do not index it directly: a byte-for-byte
// lookup is what let "Admin" through every one of the six enforcement points
// for as long as it did.
var ReservedAdminRoles = map[string]bool{
	"admin":       true,
	"super_admin": true,
}

// IsReservedAdminRole reports whether name is an admin-tier role name, folding
// ASCII case and ignoring surrounding whitespace.
//
// This comparison used to be byte-for-byte, and TestCycleFilterUserRoles_
// CaseSensitivity asserted that on purpose. The argument was sound at the time
// and is worth keeping in view: "Admin" is a different string from "admin", an
// attacker who obtains it gains nothing, *because the relying party's
// authorization policy only matches lowercase*. That last clause is the whole
// load-bearing part, and it is a statement about somebody else's code. The test
// said so itself -- if a consumer ever case-folds before its role checks, fold
// here too.
//
// That consumer arrived. BeOn3's role vocabulary is {Admin, Moderator,
// Business, PremiumUser, User, InternalService} and its ~40 controllers gate on
// [Authorize(Roles="Admin")], capital A. Under the old comparison, an operator
// who allow-listed "Admin" in VAULT_MINT_ROLES got a signed token carrying it
// -- past a check whose documented promise is that admin-tier names are refused
// unconditionally -- and an admin import writing roles ["Admin"] persisted a
// name that FilterUserRoles then declined to strip on the way into a user JWT.
// Neither is escalation inside vault42, whose admin plane runs off
// auth.admin_users and a session token and never off this claim. Both are
// escalation inside the relying party, which is the only place the claim means
// anything.
//
// Folding rather than asking every consumer to normalise is the choice that
// vault42 can actually enforce. Whitespace is trimmed on the same reasoning:
// "admin " is not a name anyone wants, and a denylist may be broader than its
// entries as long as it refuses nothing legitimate. Only names that fold to
// exactly "admin" or "super_admin" are affected.
func IsReservedAdminRole(name string) bool {
	return ReservedAdminRoles[strings.ToLower(strings.TrimSpace(name))]
}

// FilterUserRoles removes admin-tier role names from a user's role list.
// Returns a new slice; never mutates the input. Intended for the JWT
// issuance path so a manually-poked DB row can never grant admin access.
func FilterUserRoles(roles []string) []string {
	if len(roles) == 0 {
		return nil
	}
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		if !IsReservedAdminRole(r) {
			out = append(out, r)
		}
	}
	return out
}

// ClientRoles are the role names a client row may be created with.
//
// auth.clients.role was free text, and POST /client/token signs it into the
// roles claim, so whoever could write a client row chose a role name for a
// vault-signed token: super_admin included. The user table has had
// ReservedAdminRoles and the app_roles catalog for this; the client table had
// nothing. Every writer in Go (the seed file, `vault add-client`,
// POST /admin/clients) now checks this list, and migration 047 holds the same
// one as auth.client_roles() for a writer that is not Go.
// tests/spec/client_role_parity_test.go fails the build when the two differ.
//
// It is an allow-list and it is short on purpose. These are the two names the
// shipped seed files and the documentation use. A deployment that needs another
// adds it here and in a migration that replaces auth.client_roles(); that it
// takes a release is the point.
var ClientRoles = map[string]bool{
	"service":  true,
	"frontend": true,
}

// IsValidClientRole reports whether name may be the role of a new client row.
// The match is exact: an allow-list has no reason to fold case or trim, and
// "Service" is not a name anything in this tree writes.
func IsValidClientRole(name string) bool {
	return ClientRoles[name]
}

// ClientRoleNames lists ClientRoles in a stable order, for error messages.
func ClientRoleNames() []string {
	names := make([]string, 0, len(ClientRoles))
	for name := range ClientRoles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Deps holds the repositories needed for seeding.
//
// The pepper is deliberately NOT a field here. It was one, and cmd/vault's
// startup path left it unset while the CLI and the admin gateway set it, so the
// server seeded every user with an unpeppered hash that login could never
// match. A struct field that is merely absent compiles, and an empty pepper is
// a legal configuration, so nothing anywhere could tell the omission from the
// choice. It is a positional parameter of Run now, which makes forgetting it a
// compile error instead.
type Deps struct {
	Users   repository.UserRepository
	Clients repository.ClientRepository
}

// Load reads and validates a seed file from the given path.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path from trusted env var or CLI flag, not user input
	if err != nil {
		return nil, fmt.Errorf("read seed file: %w", err)
	}

	var sf File
	if err := json.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("parse seed file: %w", err)
	}

	if err := validate(&sf); err != nil {
		return nil, fmt.Errorf("validate seed file: %w", err)
	}

	return &sf, nil
}

// validate checks that all required fields are present and valid.
func validate(sf *File) error {
	if err := validateClients(sf.Clients); err != nil {
		return err
	}

	emails := make(map[string]bool)
	for i := range sf.Users {
		if sf.Users[i].Email == "" {
			return fmt.Errorf("users[%d]: email is required", i)
		}
		// Folded here, where it is stored from. Login folds what it looks up and the
		// column only ever holds a folded address, so a seeded mixed-case row could
		// never log in, and seeding the folded spelling beside it made a second account.
		folded, ok := sanitize.TrustedEmail(sf.Users[i].Email)
		if !ok {
			return fmt.Errorf("users[%d] (%s): invalid email", i, sf.Users[i].Email)
		}
		sf.Users[i].Email = folded
		u := sf.Users[i]
		if u.Password == "" {
			return fmt.Errorf("users[%d] (%s): password is required", i, u.Email)
		}
		if len(u.Password) < 15 {
			return fmt.Errorf("users[%d] (%s): password must be at least 15 characters", i, u.Email)
		}
		if emails[u.Email] {
			return fmt.Errorf("users[%d]: duplicate email %q", i, u.Email)
		}
		emails[u.Email] = true
		// Reserved admin-tier roles cannot be granted via the user table.
		// Reachability through the admins seed array (AdminUser) is the
		// only path to those tiers.
		for _, r := range u.Roles {
			if IsReservedAdminRole(r) {
				return fmt.Errorf("users[%d] (%s): role %q is reserved for the admins seed array",
					i, u.Email, r)
			}
		}
	}

	usernames := make(map[string]bool)
	for i, a := range sf.Admins {
		if a.Username == "" {
			return fmt.Errorf("admins[%d]: username is required", i)
		}
		if a.Password == "" {
			return fmt.Errorf("admins[%d] (%s): password is required", i, a.Username)
		}
		if len(a.Password) < 15 {
			return fmt.Errorf("admins[%d] (%s): password must be at least 15 characters", i, a.Username)
		}
		// rbac.IsValidRole rather than a list kept here. A local list is a third
		// vocabulary next to rbac.ValidRoles and auth.admin_roles, and the one
		// that used to live here had drifted: it accepted "admin", which rbac
		// resolves no permissions for and auth.admin_roles has no row for. That
		// still failed closed, at INSERT, as a foreign-key violation raised after
		// the clients and users from the same file were already written. Rejecting
		// it here keeps the run from half-applying and says which role is wrong.
		if !rbac.IsValidRole(a.Role) {
			return fmt.Errorf("admins[%d] (%s): role %q is not an admin tier (valid: %s)",
				i, a.Username, a.Role, adminTierNames())
		}
		if usernames[a.Username] {
			return fmt.Errorf("admins[%d]: duplicate username %q", i, a.Username)
		}
		usernames[a.Username] = true
	}

	return nil
}

// validateClients is validate's check of the clients array: a name, a role
// from ClientRoles, and no name twice. It reports the first entry that fails.
func validateClients(clients []ClientSeed) error {
	seen := make(map[string]bool)
	for i, c := range clients {
		if c.Name == "" {
			return fmt.Errorf("clients[%d]: name is required", i)
		}
		if c.Role == "" {
			return fmt.Errorf("clients[%d] (%s): role is required", i, c.Name)
		}
		if !IsValidClientRole(c.Role) {
			return fmt.Errorf("clients[%d] (%s): role %q is not a client role (allowed: %s)",
				i, c.Name, c.Role, strings.Join(ClientRoleNames(), ", "))
		}
		if seen[c.Name] {
			return fmt.Errorf("clients[%d]: duplicate name %q", i, c.Name)
		}
		seen[c.Name] = true
	}
	return nil
}

// adminTierNames renders the admin tiers for a validation error, lowest first.
// An operator who mistyped a role should not have to read the source to learn
// what the alternatives were.
func adminTierNames() string {
	names := make([]string, 0, len(rbac.ValidRoles))
	for _, r := range rbac.ValidRoles {
		names = append(names, string(r))
	}
	return strings.Join(names, ", ")
}

// Run executes the seed file against the database. Existing entries are
// skipped (idempotent). Client secrets are generated and printed to stdout.
//
// pepper is the HMAC-pepper applied to seeded user passwords, and must be the
// same value AuthService verifies logins with. An empty pepper is legal, for
// deployments that run without VAULT_PEPPER_FILE, but it has to be passed
// explicitly: a seeded account whose hash was built with a different pepper
// than login uses can never authenticate, and nothing reports that, because
// both halves are individually correct.
//
// Client secrets are never peppered. They are full-entropy random tokens where
// a pepper adds nothing.
func Run(ctx context.Context, sf *File, deps Deps, pepper string) error {
	for _, cs := range sf.Clients {
		if err := seedClient(ctx, cs, deps.Clients); err != nil {
			return fmt.Errorf("seed client %q: %w", cs.Name, err)
		}
	}

	for _, us := range sf.Users {
		if err := seedUser(ctx, us, deps.Users, pepper); err != nil {
			return fmt.Errorf("seed user %q: %w", us.Email, err)
		}
	}

	return nil
}

func seedClient(ctx context.Context, cs ClientSeed, clients repository.ClientRepository) error {
	existing, err := clients.GetByName(ctx, cs.Name)
	if err != nil {
		return err
	}
	if existing != nil {
		fmt.Printf("seed: client %q already exists (id=%s), skipping\n", cs.Name, existing.ID)
		return nil
	}

	clientID, err := vaultcrypto.RandomUUID()
	if err != nil {
		return fmt.Errorf("generate client ID: %w", err)
	}
	secret, err := vaultcrypto.RandomHex(32)
	if err != nil {
		return fmt.Errorf("generate client secret: %w", err)
	}
	secretHash, err := hashPassword(secret)
	if err != nil {
		return fmt.Errorf("hash client secret: %w", err)
	}

	now := time.Now()
	client := &model.Client{
		ID:           clientID,
		Name:         cs.Name,
		SecretHash:   secretHash,
		Role:         cs.Role,
		Scopes:       cs.Scopes,
		RedirectURIs: cs.RedirectURIs,
		Active:       true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	// Delivered before the row is created, for the same reason EnsureFirstAdmin
	// does it in that order: only the Argon2id hash is stored, so a secret that
	// was never handed over leaves a client nobody can authenticate as, and
	// seeding is idempotent by name so no re-run will mint a second one.
	dest, err := firstboot.Deliver("VAULT_CLIENT_SECRET_"+cs.Name, secret)
	if err != nil {
		return fmt.Errorf("deliver client secret: %w", err)
	}

	if err := clients.Create(ctx, client); err != nil {
		return fmt.Errorf("create: %w", err)
	}

	fmt.Printf("seed: client %q created (id=%s); its secret was written to %s and is not in this output\n",
		cs.Name, clientID, dest)
	return nil
}

// RunAdmins seeds admin gateway users from the seed file. Existing admins
// (matched by username) are skipped, and so is an admin this seed already
// created once and that no longer exists (see seededAdminKey). This is safe to
// call without admin entries in the seed file — it simply does nothing.
//
// markers is where the once-only record per seeded username is kept
// (auth.admin_config, the table EnsureFirstAdmin keeps its marker in).
//
// pepper is the optional HMAC-pepper applied to admin password hashes; empty
// means no pepper (back-compat). Must match the value used by the admin
// gateway login flow, otherwise admins cannot authenticate.
func RunAdmins(ctx context.Context, sf *File, admins repository.AdminUserRepository, markers repository.AdminConfigRepository, pepper string) error {
	for _, as := range sf.Admins {
		if err := seedAdmin(ctx, as, admins, markers, pepper); err != nil {
			return fmt.Errorf("seed admin %q: %w", as.Username, err)
		}
	}
	return nil
}

// seededAdminMarkerPrefix names the auth.admin_config rows that record which
// seed usernames have been created. The rest of the key is the SHA-256 of the
// username, so GET /admin/config, which a viewer can read, does not list the
// seeded admins by name, and the colon puts the key outside the shape PUT and
// DELETE /admin/config/{key} accept.
const seededAdminMarkerPrefix = "seed_admin_created:"

// seededAdminKey is the marker key for one seed username.
//
// Revoking an admin deletes its row, and the gateway applies the seed file on
// every boot matching by username only, so a revoked seeded admin used to come
// back at the next restart: original role, the seed file's password, no TOTP.
// Whoever had been offboarded only had to wait for a restart. The marker is
// written when the seed creates (or first finds) the account and is never
// removed, so an absent account with a marker was revoked and stays revoked.
func seededAdminKey(username string) string {
	sum := sha256.Sum256([]byte(username))
	return seededAdminMarkerPrefix + hex.EncodeToString(sum[:])
}

func seedAdmin(ctx context.Context, as AdminSeed, admins repository.AdminUserRepository, markers repository.AdminConfigRepository, pepper string) error {
	marker := seededAdminKey(as.Username)
	existing, err := admins.GetByUsername(ctx, as.Username)
	if err != nil {
		return err
	}
	if existing != nil {
		// Recorded here as well, so an admin seeded before the marker existed
		// is covered from the first boot that sees it, not only those created
		// from now on.
		if _, err := markers.ClaimIfAbsent(ctx, marker, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return fmt.Errorf("record seeded admin marker: %w", err)
		}
		fmt.Printf("seed: admin %q already exists (id=%s), skipping\n", as.Username, existing.ID)
		return nil
	}

	// Fails closed: when the marker cannot be read, a revoked admin cannot be
	// told from a new seed entry, and recreating it is the thing to avoid.
	seededAt, err := markers.Get(ctx, marker)
	if err != nil {
		return fmt.Errorf("read seeded admin marker: %w", err)
	}
	if seededAt != "" {
		fmt.Printf("seed: admin %q was created from the seed file at %s and has since been revoked; not recreating it. "+
			"Remove it from the seed file, or create a new admin through POST /admin/admins\n", as.Username, seededAt)
		return nil
	}

	id, err := vaultcrypto.RandomUUID()
	if err != nil {
		return fmt.Errorf("generate admin ID: %w", err)
	}
	passwordHash, err := hashPassword(as.Password, pepper)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	createdBy, err := seedAdminCreator(ctx, admins)
	if err != nil {
		return err
	}

	now := time.Now()
	admin := &model.AdminUser{
		ID:           id,
		Username:     as.Username,
		PasswordHash: passwordHash,
		Role:         as.Role,
		CreatedAt:    now,
		UpdatedAt:    now,
		CreatedBy:    createdBy,
	}

	if err := admins.Create(ctx, admin); err != nil {
		return fmt.Errorf("create: %w", err)
	}

	// After the admin exists, as EnsureFirstAdmin orders its marker: a failure
	// here leaves a usable admin and an error, and the next boot finds the
	// account and records the marker on the branch above.
	if _, err := markers.ClaimIfAbsent(ctx, marker, now.UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("record seeded admin marker: %w", err)
	}

	fmt.Printf("seed: admin %q created (id=%s, role=%s)\n", as.Username, id, as.Role)
	return nil
}

// seedAdminCreator picks the admin that a seeded row is attributed to.
//
// A seed file names a role and never an actor, so before migration 016 these
// rows went in with created_by NULL. 016 refuses an unattributed admin once any
// admin exists, because "omit created_by" would otherwise be the whole bypass of
// the rank ceiling. The deployment owner applying the seed file is, in practice,
// whoever holds the highest-ranked account, so that is the account recorded; it
// is also the only choice that can satisfy the ceiling for a seeded super_admin.
//
// An empty table means first boot and there is nothing to attribute to, which is
// the one case 016 lets through with no creator.
func seedAdminCreator(ctx context.Context, admins repository.AdminUserRepository) (string, error) {
	existing, err := admins.List(ctx)
	if err != nil {
		return "", fmt.Errorf("list admins: %w", err)
	}

	best, bestRank := "", -1
	for _, a := range existing {
		if a == nil {
			continue
		}
		if rank := adminRoleRank(a.Role); rank > bestRank {
			best, bestRank = a.ID, rank
		}
	}
	return best, nil
}

// adminTierRanks is the rank column of auth.admin_roles, keyed by the rbac
// constants so a renamed or deleted tier is a compile error rather than a row
// that silently stops matching.
//
// The numbers are migration 001's, and only their order is used. They are
// restated rather than derived because the two places that could supply them
// both have a defect. The database has the authoritative copy, but reaching it
// needs a repository for auth.admin_roles that does not exist and a signature
// change to RunAdmins reaching cmd/admin-gateway, and the query would only
// detect drift on a deployment that actually seeds. rbac.ValidRoles is in this
// process, but it is an exported slice: any importer can sort it in place, a
// role picker wanting the strongest tier first is the ordinary way that happens,
// and reading a position out of it would then invert every rank here at runtime
// with nothing in rbac changed to notice. A private table keyed by constants can
// be neither reordered from outside nor drift unseen, because
// TestTheAdminTierRanksMirrorTheRanksMigration001Seeds reads the migration.
var adminTierRanks = map[rbac.Role]int{
	rbac.RoleViewer:     1,
	rbac.RoleOperator:   2,
	rbac.RoleSuperAdmin: 3,
}

// adminRoleRank mirrors the rank column of auth.admin_roles. Unknown roles sort
// below every known one so they are never chosen as a creator: a role that rbac
// does not recognize authorizes nothing, whatever the database ranks it.
func adminRoleRank(role string) int {
	if rank, ok := adminTierRanks[rbac.Role(role)]; ok {
		return rank
	}
	return -1
}

func seedUser(ctx context.Context, us UserSeed, users repository.UserRepository, pepper string) error {
	existing, err := users.GetByEmail(ctx, us.Email)
	if err != nil {
		return err
	}
	if existing != nil {
		fmt.Printf("seed: user id=%s already exists, skipping\n", existing.ID)
		return nil
	}

	userID, err := vaultcrypto.RandomUUID()
	if err != nil {
		return fmt.Errorf("generate user ID: %w", err)
	}
	passwordHash, err := hashPassword(us.Password, pepper)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	locale := us.Locale
	if locale == "" {
		locale = "en"
	}

	emailVerified := true
	if us.EmailVerified != nil {
		emailVerified = *us.EmailVerified
	}

	now := time.Now()
	user := &model.User{
		ID:            userID,
		Email:         us.Email,
		PasswordHash:  passwordHash,
		DisplayName:   us.DisplayName,
		Locale:        locale,
		EmailVerified: emailVerified,
		CreatedAt:     now,
		UpdatedAt:     now,
		Roles:         us.Roles,
	}

	if err := users.Create(ctx, user); err != nil {
		return fmt.Errorf("create: %w", err)
	}

	fmt.Printf("seed: user id=%s created\n", userID)
	return nil
}

// hashPassword is the Argon2id hasher used for every seeded credential. It is
// a variable so tests can drive the hashing-failure paths, which are otherwise
// only reachable when the process-wide argon2 semaphore is saturated.
// Production never reassigns it.
var hashPassword = vaultcrypto.HashPassword
