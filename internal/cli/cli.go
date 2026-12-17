// Package cli implements administrative CLI commands for The Vault.
// All commands require the admin credential, taken from ADMIN_TOKEN_FILE or,
// with a warning that it is disclosed through argv, from --admin-token.
// Available commands:
// add-client, list-clients, revoke-all-sessions, rotate-admin-token,
// rotate-jwks, seed, cleanup-recovery, and export-audit.
// The revoke-client, rotate-client-secret, lock-user, unlock-user and
// cleanup-audit subcommands are retired stubs that print an error and redirect
// to the plane that owns the capability; they issue no database write.
package cli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/config"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/firstboot"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/seed"
)

// CLI handles administrative commands executed from the command line.
// Every command requires a valid --admin-token for authentication.
type CLI struct {
	clients     repository.ClientRepository
	users       repository.UserRepository
	tokens      repository.RefreshTokenRepository
	adminConfig repository.AdminConfigRepository
	audit       repository.AuditRepository
	// recovery prunes the account-recovery escrow. Attached separately via
	// WithRecoveryPruner, not taken by New: everything else that touches the
	// escrow holds the append-only interface, and only this command and the
	// retention sweeper are handed something that can delete from it.
	recovery repository.AccountRecoveryPruner
	// pepper is forwarded to seed.Run so CLI-driven seeding produces hashes
	// that match the runtime auth-service's pepper. Empty = no pepper.
	pepper string
	// failed records that a recognized command reported an error.
	//
	// Run returns whether a command was RECOGNIZED, which is not whether it
	// worked, and cmd/vault turned that single bool straight into a bare return
	// -- so every failure the CLI printed exited 0. An init container gating on
	// the exit status of `vault seed` saw success while nothing had been seeded,
	// and the same was true of every other subcommand.
	//
	// Kept here rather than exiting inside each command: exitProcess must not
	// return, so calling it from thirty-three sites would turn every test that
	// drives an error path into a panic. Recording it leaves the bool contract
	// alone and lets one caller decide the process's fate.
	failed bool
	// provisionedAdminToken is the admin credential the operator mounted at
	// ADMIN_TOKEN_FILE, either an Argon2id hash or the plaintext token. It seeds
	// admin_token_hash on first boot so the credential never has to be minted
	// and printed to stdout.
	provisionedAdminToken string
	// provisionedAdminErr defers a failed read to InitAdminToken, the only
	// caller that can report it: New has no error return, and dropping the error
	// would restore the silent fall-through to a generated token that the mount
	// was supposed to replace.
	provisionedAdminErr error
}

// New creates a new CLI handler with the given repositories.
func New(clients repository.ClientRepository, users repository.UserRepository, tokens repository.RefreshTokenRepository, adminConfig repository.AdminConfigRepository, audit repository.AuditRepository, pepper string) *CLI {
	token, err := loadProvisionedAdminToken()
	return &CLI{
		clients:               clients,
		users:                 users,
		tokens:                tokens,
		adminConfig:           adminConfig,
		audit:                 audit,
		pepper:                pepper,
		provisionedAdminToken: token,
		provisionedAdminErr:   err,
	}
}

// WithRecoveryPruner attaches the account-recovery escrow pruner that
// `vault cleanup-recovery` needs. Without it the command reports that the
// repository is unavailable rather than silently doing nothing.
func (c *CLI) WithRecoveryPruner(pruner repository.AccountRecoveryPruner) *CLI {
	c.recovery = pruner
	return c
}

// Run executes a CLI command from the given args. It returns true if a command
// was recognized and handled, false otherwise. The admin token is extracted
// from --admin-token and verified before any command executes.
func (c *CLI) Run(ctx context.Context, args []string) bool {
	if len(args) < 2 {
		return false
	}

	adminToken := ""
	for i, arg := range args {
		if arg == "--admin-token" && i+1 < len(args) {
			adminToken = args[i+1]
		}
	}
	if adminToken != "" {
		warnAdminTokenInArgv()
	}

	if !c.authenticate(ctx, adminToken) {
		fmt.Fprintln(os.Stderr, "ERROR: Admin authentication required. Set ADMIN_TOKEN_FILE to a file holding the admin token, or pass --admin-token, which discloses it through /proc/<pid>/cmdline.")
		exitProcess(1)
	}

	// Deliberately NOT exiting here on c.failed, though that would be the
	// coverable place: exitProcess is a stubbable seam and cmd/vault's os.Exit
	// is not, so a test can observe one and not the other.
	//
	// It does not work. Every test that drives a failing command through Run --
	// TestRun_RoutesRetiredCleanupAudit among them, since the retired stubs are
	// failures -- would reach the real os.Exit and take the test binary with it.
	// The seam only helps a test that knows to stub it, and these do not have to.
	// So the failure is recorded here and read once by cmd/vault.
	switch args[1] {
	case "add-client":
		return c.addClient(ctx, args)
	case "list-clients":
		return c.listClients(ctx)
	case "revoke-client":
		return c.revokeClient(ctx, args)
	case "rotate-client-secret":
		return c.rotateClientSecret(ctx, args)
	case "lock-user":
		return c.lockUser(ctx, args)
	case "unlock-user":
		return c.unlockUser(ctx, args)
	case "revoke-all-sessions":
		return c.revokeAllSessions(ctx)
	case "rotate-admin-token":
		return c.rotateAdminToken(ctx)
	case "rotate-jwks":
		return c.rotateJWKS(args)
	case "seed":
		return c.runSeed(ctx, args)
	case "cleanup-audit":
		return c.cleanupAudit(ctx, args)
	case "cleanup-recovery":
		return c.cleanupRecovery(ctx, args)
	case "export-audit":
		return c.exportAudit(ctx, args)
	default:
		return false
	}
}

// authenticate resolves the admin credential, preferring ADMIN_TOKEN_FILE.
//
// A flag is the one delivery mechanism for a secret that cannot be made safe:
// every argument of a running process is readable through /proc/<pid>/cmdline by
// anything running as the same uid, it appears in `ps` and in container process
// listings, and the shell keeps it in history afterwards. cmd/recover says the
// same about --dsn and warns; the difference here is that the safe path is now
// the default one, following the _FILE convention this repo already uses for
// ADMIN_TOKEN, BRIDGE_ADMIN_TOKEN and VAULT_PEPPER.
//
// The mounted file is tried first and the flag is the fallback rather than the
// other way round, so an operator who has done nothing gets the safe path, and a
// mount that is no longer the credential in force does not lock them out of a
// command they authenticated correctly.
func (c *CLI) authenticate(ctx context.Context, flagToken string) bool {
	if c.provisionedAdminToken != "" {
		if storedHash, err := c.adminConfig.Get(ctx, "admin_token_hash"); err == nil && storedHash != "" {
			if c.provisionedTokenMatches(storedHash) {
				return true
			}
		}
	}
	return c.verifyAdminToken(ctx, flagToken)
}

// warnAdminTokenInArgv says out loud that a credential passed on the command
// line is already disclosed. The process cannot rewrite its own argv, so this is
// the only move left, and it is worth making while the operator is still at the
// keyboard.
func warnAdminTokenInArgv() {
	fmt.Fprintln(os.Stderr, "WARNING: --admin-token puts the admin credential in this process's argv, where it is "+
		"readable by every process on this host via /proc/<pid>/cmdline, shows in `ps` and container process listings, "+
		"and is kept in shell history. Set ADMIN_TOKEN_FILE to a file holding the token instead, and rotate this one.")
}

func (c *CLI) verifyAdminToken(ctx context.Context, token string) bool {
	if token == "" {
		return false
	}
	storedHash, err := c.adminConfig.Get(ctx, "admin_token_hash")
	if err != nil || storedHash == "" {
		return false
	}
	valid, _ := vaultcrypto.VerifyPassword(token, storedHash)
	return valid
}

func (c *CLI) addClient(ctx context.Context, args []string) bool {
	name := getFlag(args, "--name")
	role := getFlag(args, "--role")
	scopes := getFlag(args, "--scopes")

	if name == "" || role == "" {
		return c.fail("Usage: vault add-client --admin-token <token> --name <name> --role <role> --scopes <scopes>\n")
	}

	// The role becomes the roles claim of every token this client is issued, so
	// it comes from a fixed list. Refused here with the list in the message
	// rather than left to migration 047's trigger, whose error names a rule and
	// not the alternatives.
	if !seed.IsValidClientRole(role) {
		return c.fail("ERROR: role %q is not a client role (allowed: %s)\n", role, strings.Join(seed.ClientRoleNames(), ", "))
	}

	// Generate client ID and secret
	clientID, err := vaultcrypto.RandomUUID()
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}
	secret, err := vaultcrypto.RandomHex(32)
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}
	secretHash, err := hashPassword(secret)
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}

	scopeList := strings.Split(scopes, ",")
	now := time.Now()

	client := &model.Client{
		ID:         clientID,
		Name:       name,
		SecretHash: secretHash,
		Role:       role,
		Scopes:     scopeList,
		Active:     true,
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	// Delivered before the row is created: only the Argon2id hash is stored, so
	// a secret that could not be handed over leaves a client nobody can
	// authenticate as and no command can repair.
	dest, err := firstboot.Deliver("VAULT_CLIENT_SECRET_"+name, secret)
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}

	if err := c.clients.Create(ctx, client); err != nil {
		return c.fail("ERROR: %v\n", err)
	}

	fmt.Printf("Client created:\n  ID: %s\n  Secret written to: %s (not shown here, and not shown again)\n", clientID, dest)
	if err := c.recordAction(ctx, audit.AdminClientCreate, clientID, map[string]interface{}{
		"client_name": name,
		"role":        role,
		"scopes":      scopeList,
	}); err != nil {
		return c.fail("ERROR: the client exists, but its audit row was not written: %v\n", err)
	}
	return true
}

// recordAction writes the audit row of a state-changing command (V42C-20).
// add-client, revoke-all-sessions and rotate-admin-token changed the
// deployment and left no row, where the admin gateway's routes for the same
// actions write one. The row goes through the logger the API uses, under the
// API's event type, synchronously, with actor "cli" because the command
// authenticates with the deployment's admin token and not as an admin account.
// It is written after the change, so a failure cannot undo it: the command
// then exits non-zero and says the action happened without its row.
func (c *CLI) recordAction(ctx context.Context, eventType, clientID string, metadata map[string]interface{}) error {
	if c.audit == nil {
		return errors.New("no audit repository is wired")
	}
	metadata["actor"] = "cli"
	return audit.NewLogger(c.audit, 0).Log(audit.Required(ctx), eventType, "", clientID, "", "", "", "", metadata)
}

func (c *CLI) listClients(ctx context.Context) bool {
	clients, err := c.clients.List(ctx)
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}
	for _, cl := range clients {
		status := "active"
		if !cl.Active {
			status = "revoked"
		}
		fmt.Printf("  %s  %s  [%s]  scopes=%v\n", cl.ID, cl.Name, status, cl.Scopes)
	}
	return true
}

// revokeClient is retired. Deactivating a client from cmd/vault ran as the
// vault_app role, which holds only SELECT and INSERT on auth.clients (migration
// 001): the UPDATE that clears active failed with 42501 insufficient_privilege,
// so the command has been dead since the schema was first cut, and even had it
// run it would leave no audit trail. Client revocation belongs on the admin
// gateway, which audits the action and runs as vault_admin.
//
// The command stays recognized (returns true) so cmd/vault does not treat it as
// an unknown argument and fall through to booting the server. It issues no
// database write.
func (c *CLI) revokeClient(_ context.Context, _ []string) bool {
	return c.fail("ERROR: revoke-client is retired. Revoke a client on the admin gateway: POST /admin/clients/{id}/revoke (operator role, mTLS loopback). The vault CLI no longer writes client state.\n")
}

// rotateClientSecret is retired for the same reason as revokeClient: rotating a
// secret from cmd/vault ran as the vault_app role, whose SELECT+INSERT-only grant
// on auth.clients (migration 001) fails the UPDATE with 42501, and it printed a
// fresh secret to stdout with no audit trail. Secret rotation belongs on the
// admin gateway, which audits the action and runs as vault_admin.
//
// The command stays recognized (returns true) so cmd/vault does not fall through
// to booting the server. It issues no database write.
func (c *CLI) rotateClientSecret(_ context.Context, _ []string) bool {
	return c.fail("ERROR: rotate-client-secret is retired. Rotate a client secret on the admin gateway: POST /admin/clients/{id}/rotate (operator role, mTLS loopback). The vault CLI no longer writes client state.\n")
}

// lockUser is retired. Locking an account from cmd/vault ran as the vault_app
// role and set auth.users.locked_until directly: no audit row, no session
// revocation, and — because vault_app writes the same column the admin plane
// uses for containment — it could silently release or override a lock an admin
// had imposed. Account containment belongs on the admin gateway, which audits
// the action, revokes the target's refresh tokens, and runs as vault_admin.
//
// The command stays recognized (returns true) so cmd/vault does not treat it as
// an unknown argument and fall through to booting the server. It issues no
// database write.
func (c *CLI) lockUser(_ context.Context, _ []string) bool {
	return c.fail("ERROR: lock-user is retired. Lock accounts on the admin gateway: POST /admin/users/{id}/lock (operator role, mTLS loopback). The vault CLI no longer writes account locks.\n")
}

// unlockUser is retired for the same reason as lockUser: a vault_app Unlock here
// could release a lock the admin plane set, with no audit trail. Use the admin
// gateway's unlock route instead.
func (c *CLI) unlockUser(_ context.Context, _ []string) bool {
	return c.fail("ERROR: unlock-user is retired. Unlock accounts on the admin gateway: POST /admin/users/{id}/unlock (operator role, mTLS loopback). The vault CLI no longer writes account unlocks.\n")
}

func (c *CLI) revokeAllSessions(ctx context.Context) bool {
	// Nuclear option: revoke ALL refresh tokens system-wide
	fmt.Println("WARNING: Revoking ALL refresh tokens system-wide.")
	deleted, err := c.tokens.DeleteExpired(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR cleaning expired tokens: %v\n", err)
	} else {
		fmt.Printf("Cleaned %d expired tokens.\n", deleted)
	}
	// End every access token first (one row, migration 051), then revoke
	// every refresh token. Revoking only the refresh tokens left each access
	// token working for the rest of its lifetime after "All sessions revoked".
	// The refresh half runs even when the stamp fails: it does not depend on
	// it, and skipping it made a missing 051 or grant revoke nothing (R6 V2-5).
	accessErr := c.users.InvalidateAllSessions(ctx)
	refreshErr := c.tokens.RevokeAll(ctx)
	// Recorded whatever the outcome: a half-done revocation is the case the
	// trail most needs to show.
	auditErr := c.recordAction(ctx, audit.AdminSessionRevoke, "", map[string]interface{}{
		"scope":                "all",
		"target":               "user_refresh_tokens",
		"access_tokens_ended":  accessErr == nil,
		"refresh_tokens_ended": refreshErr == nil,
	})
	switch {
	case accessErr != nil && refreshErr != nil:
		return c.fail("ERROR: access tokens NOT ended (%v) and refresh tokens NOT revoked (%v)\n", accessErr, refreshErr)
	case accessErr != nil:
		return c.fail("ERROR: refresh tokens revoked, access tokens NOT ended: %v\nEvery session ends when its current access token expires; apply migration 051 and run this again to end them now.\n", accessErr)
	case refreshErr != nil:
		return c.fail("ERROR: access tokens ended, refresh tokens NOT revoked: %v\n", refreshErr)
	case auditErr != nil:
		return c.fail("ERROR: all sessions revoked, but the audit row was not written: %v\n", auditErr)
	}
	fmt.Println("All sessions revoked.")
	return true
}

func (c *CLI) rotateAdminToken(ctx context.Context) bool {
	newToken, err := vaultcrypto.RandomHex(32) // 256-bit
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}
	hash, err := hashPassword(newToken)
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}
	// Delivered before the hash is installed, for the same reason as
	// InitAdminToken: a rotation the operator cannot receive locks every
	// administrative subcommand out of the deployment.
	dest, err := firstboot.Deliver("VAULT_ADMIN_TOKEN", newToken)
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}
	if err := c.adminConfig.Set(ctx, "admin_token_hash", hash); err != nil {
		return c.fail("ERROR: %v\n", err)
	}
	fmt.Printf("Admin token rotated; the new token was written to %s and is not shown here.\n", dest)
	if err := c.recordAction(ctx, audit.AdminAction, "", map[string]interface{}{
		"action": "rotate_admin_token",
	}); err != nil {
		return c.fail("ERROR: the admin token was rotated, but the audit row was not written: %v\n", err)
	}
	return true
}

// rotateJWKS mints a signing key. --output is required: without it the command
// wrote a PKCS#1 RSA private key to stdout, and that key signs every access
// token the deployment issues. Run from a Job or an init container — which is
// how key rotation is actually driven — stdout is the pod log, so the private
// half of the signing key ended up in the aggregator alongside the tokens it
// signs. There is no safe way to print it, only a safe file to put it in, which
// is what --output already was.
func (c *CLI) rotateJWKS(args []string) bool {
	output := getFlag(args, "--output")
	if output == "" {
		return c.fail("ERROR: rotate-jwks requires --output <path>: the private key is written to that file at mode 0600 and is never printed.\n")
	}

	// Generate new RSA-2048 key pair
	privateKey, err := vaultcrypto.GenerateRSAKeyPair()
	if err != nil {
		return c.fail("ERROR: generate RSA key pair: %v\n", err)
	}

	// Generate new UUID kid
	kid, err := vaultcrypto.RandomUUID()
	if err != nil {
		return c.fail("ERROR: generate key ID: %v\n", err)
	}

	// Encode private key to PEM
	derBytes := x509.MarshalPKCS1PrivateKey(privateKey)
	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: derBytes,
	}
	pemBytes := pem.EncodeToMemory(pemBlock)

	if err := writeKeyFileExclusive(output, pemBytes); err != nil {
		return c.fail("ERROR: write key file: %v\n", err)
	}
	fmt.Printf("kid: %s\nPrivate key written to: %s\n", kid, output)

	fmt.Fprintln(os.Stderr, "NOTE: Vault generates JWKS keys in memory at startup. To use this key,")
	fmt.Fprintln(os.Stderr, "configure the key file path and restart the service.")
	return true
}

// writeKeyFileExclusive writes a private key to a path the process must create
// itself.
//
// O_EXCL rather than os.WriteFile, on the model of cmd/recover's openOutput: it
// refuses to follow a symlink planted at the path, because open(2) with
// O_CREAT|O_EXCL fails with EEXIST on a symlink whether or not its target
// exists, and os.WriteFile would otherwise have written the signing key through
// it at whatever mode the attacker's file already carried. It also refuses to
// truncate a key that is already there, which would leave the previous key's
// mode in place and the previous key gone.
func writeKeyFileExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the operator names their own key file
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	return errors.Join(werr, f.Close())
}

// argon2idPrefix marks the PHC-encoded form of an Argon2id hash and is what
// tells ADMIN_TOKEN_FILE's two accepted forms apart. Config.Validate has
// already refused to start on anything carrying this prefix that is not a
// complete hash.
const argon2idPrefix = "$argon2id$"

// loadProvisionedAdminToken reads the admin credential the operator mounted at
// ADMIN_TOKEN_FILE, or returns "" when there is none.
//
// Read here rather than carried on config.Config, following how cmd/vault reads
// SIGNING_KEY: this is the secret's only consumer, and under
// VAULT_SECRET_FILE_CONSUME the read destroys the file, so a second reader
// would get nothing. Config parsed this file for its whole life and stored it
// in a field no code path ever read, which is what let a mounted admin token be
// silently replaced by a generated one.
func loadProvisionedAdminToken() (string, error) {
	if os.Getenv("ADMIN_TOKEN_FILE") == "" {
		return "", nil
	}
	token, err := config.LoadSecret("ADMIN_TOKEN")
	// This read is the one that destroys the file, so a boot that finds it gone
	// under VAULT_SECRET_FILE_CONSUME is looking at its own earlier work, not at
	// a mount that never arrived. Nothing is lost with the file: the hash went
	// into auth.admin_config on the boot that consumed it and is what
	// authenticates from then on. Without this arm every later boot reported
	// "Admin token init error: read ADMIN_TOKEN_FILE ..." on a healthy
	// deployment, and config.checkAdminTokenFile refused to start at all.
	if err != nil && errors.Is(err, fs.ErrNotExist) && config.SecretFilesAreConsumed() {
		return "", nil
	}
	return token, err
}

// InitAdminToken installs the initial admin token on first boot.
//
// ADMIN_TOKEN_FILE wins when set: the operator has already chosen the
// credential and knows its plaintext, so nothing needs to be minted and nothing
// secret reaches stdout. Only when no file is mounted is a token generated and
// printed once.
//
// If a hash already exists in the database it is left alone, because it may be
// the result of rotate-admin-token and re-seeding from the file would silently
// undo that rotation on the next restart.
func (c *CLI) InitAdminToken(ctx context.Context) error {
	if c.provisionedAdminErr != nil {
		return fmt.Errorf("read ADMIN_TOKEN_FILE: %w", c.provisionedAdminErr)
	}

	existing, _ := c.adminConfig.Get(ctx, "admin_token_hash")
	if existing != "" {
		// Not fatal, but not silent either: an operator whose mounted file is no
		// longer the credential in force will otherwise keep authenticating with
		// it and blame the CLI.
		if c.provisionedAdminToken != "" && !c.provisionedTokenMatches(existing) {
			fmt.Fprintln(os.Stderr, "WARNING: the admin token in ADMIN_TOKEN_FILE is not the one in force; the database already holds a different hash. Run rotate-admin-token to change the admin token.")
		}
		return nil
	}

	if c.provisionedAdminToken != "" {
		hash := c.provisionedAdminToken
		if !strings.HasPrefix(hash, argon2idPrefix) {
			// The file may hold the plaintext token instead of its hash, which is
			// what scripts/generate-secrets.sh writes and what
			// charts/vault/templates/NOTES.txt tells operators to cat into
			// --admin-token. Only the hash is ever stored.
			var err error
			hash, err = hashPassword(hash)
			if err != nil {
				return fmt.Errorf("hash admin token from ADMIN_TOKEN_FILE: %w", err)
			}
		}
		if err := c.adminConfig.Set(ctx, "admin_token_hash", hash); err != nil {
			return err
		}
		fmt.Println("Admin token taken from ADMIN_TOKEN_FILE.")
		return nil
	}

	token, err := vaultcrypto.RandomHex(32)
	if err != nil {
		return fmt.Errorf("generate admin token: %w", err)
	}
	hash, err := hashPassword(token)
	if err != nil {
		return fmt.Errorf("hash admin token: %w", err)
	}
	// Claim first, deliver second, and deliver only if the claim was won.
	//
	// The Get above and a Set here are two statements, and cmd/vault runs this on
	// every boot of every replica: the chart ships three. Each reads an empty
	// key, each mints, and the last write wins, so the operator is handed three
	// credentials of which exactly one authenticates -- reproduced 15 times out
	// of 15 -- with nothing marking which. That was survivable while the
	// credential went to a shared log an operator could search. It is not now
	// that it goes to a per-pod memory volume that dies with its pod, while the
	// hash persists and every subcommand that could rotate it is behind the
	// token itself.
	//
	// ClaimIfAbsent is one statement, and the loser is handed the incumbent hash
	// rather than its own.
	claimed, err := c.adminConfig.ClaimIfAbsent(ctx, "admin_token_hash", hash)
	if err != nil {
		return err
	}
	if claimed != hash {
		// Another replica minted the token that is in force. Delivering this one
		// would hand the operator a second credential that authenticates as
		// nothing, in a sink where it cannot be told from the real one.
		fmt.Println("FIRST BOOT: another replica minted the admin token first; this one is not in force and was discarded.")
		return nil
	}

	// The hash is committed and the token is still nobody's, which is the one
	// window this ordering opens. Release the claim before refusing, or the next
	// boot finds a hash it will not mint past and no admin token exists again.
	// The refusal is firstboot's, and it does not return.
	dest, err := firstboot.Deliver("VAULT_ADMIN_TOKEN", token)
	if err != nil {
		if delErr := c.adminConfig.Delete(ctx, "admin_token_hash"); delErr != nil {
			log.Printf("CRITICAL: the admin token could not be delivered and its hash could not "+
				"be withdrawn either (%v). admin_token_hash now holds the hash of a token nobody "+
				"has; delete that row by hand before the next boot, or no admin token can ever "+
				"be minted again.", delErr)
		}
		return firstboot.Refuse(fmt.Errorf("deliver admin token: %w", err))
	}
	fmt.Printf("FIRST BOOT: an admin token was generated and written to %s; it is not in this output and will not be shown again.\n", dest)
	return nil
}

// provisionedTokenMatches reports whether ADMIN_TOKEN_FILE still describes the
// credential stored in the database. The plaintext form costs one Argon2id
// verification per boot, which is the price of telling an operator the truth
// about whether their mount is in force.
func (c *CLI) provisionedTokenMatches(storedHash string) bool {
	if strings.HasPrefix(c.provisionedAdminToken, argon2idPrefix) {
		// Both sides are already Argon2id output, so there is nothing here an
		// attacker guesses a byte at a time, and this runs once at boot with no
		// response to time it against. Constant time anyway: the alternative is a
		// scan hit on every run that a reader has to re-derive as benign, and a
		// known-benign hit is what trains people to skip the real one.
		return vaultcrypto.SecureCompare(c.provisionedAdminToken, storedHash)
	}
	ok, _ := vaultcrypto.VerifyPassword(c.provisionedAdminToken, storedHash)
	return ok
}

func (c *CLI) runSeed(ctx context.Context, args []string) bool {
	file := getFlag(args, "--file")
	if file == "" {
		return c.fail("Usage: vault seed --admin-token <token> --file <path>\n")
	}

	sf, err := seed.Load(file)
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}

	if err := seed.Run(ctx, sf, seed.Deps{Users: c.users, Clients: c.clients}, c.pepper); err != nil {
		return c.fail("ERROR: %v\n", err)
	}

	fmt.Println("Seeding complete.")
	return true
}

// cleanupAudit is retired (F-17). It reached a capability the RBAC model grants
// no admin, behind a gate the role running it can rewrite.
//
// internal/rbac/rbac.go says audit access "is read-only by design: there is no
// corresponding write or delete permission, because an admin who can edit the
// audit trail can erase their own actions", and no admin tier holds an
// audit-delete permission. Migration 018 grants EXECUTE on
// audit.cleanup_old_entries to vault_app and deliberately not to vault_admin, so
// the admin plane cannot run this at all — while cmd/vault, running as vault_app,
// could, gated only by admin_token_hash in auth.admin_config, a table migration
// 001 grants vault_app SELECT, INSERT and UPDATE on. The caller could overwrite
// its own gate, which makes the token operator convenience and not an
// authorization boundary.
//
// Retiring rather than promoting it to the admin gateway is the honest
// resolution. Promoting would mean granting vault_admin EXECUTE on the purge
// function and minting the audit-delete permission rbac refuses on purpose —
// a migration, and a reversal of a decision the codebase argues for.
//
// Nothing is lost. Audit retention is VAULT_AUDIT_RETENTION_DAYS, swept in
// process by internal/audit.Retention through the same SECURITY DEFINER
// function: declarative, part of the deployment rather than of whoever holds the
// CLI token, and not aimable at an arbitrary cutoff.
//
// The command stays recognized (returns true) so cmd/vault does not treat it as
// an unknown argument and fall through to booting the server. It issues no
// database write.
func (c *CLI) cleanupAudit(_ context.Context, _ []string) bool {
	return c.fail("ERROR: cleanup-audit is retired. Audit retention is set with VAULT_AUDIT_RETENTION_DAYS, which the server sweeps at startup and every 6h. No admin tier holds an audit-delete permission, and the vault CLI no longer deletes audit entries on demand.\n")
}

// cleanupRecovery purges account-recovery escrow records past a horizon. It is
// the on-demand half of VAULT_RECOVERY_RETENTION_DAYS, and the only supported
// way to remove an escrow record: the table is append-only and both application
// roles have DELETE revoked, so an Operator honoring a later erasure of the
// escrow itself has nothing else to reach for.
func (c *CLI) cleanupRecovery(ctx context.Context, args []string) bool {
	daysStr := getFlag(args, "--retention-days")
	if daysStr == "" {
		return c.fail("Usage: vault cleanup-recovery --admin-token <token> --retention-days <N>\n")
	}
	days, err := strconv.Atoi(daysStr)
	if err != nil || days < 1 {
		return c.fail("ERROR: --retention-days must be a positive integer\n")
	}
	if c.recovery == nil {
		return c.fail("ERROR: account recovery repository not available\n")
	}
	olderThan := time.Now().AddDate(0, 0, -days)
	deleted, err := c.recovery.Prune(ctx, olderThan)
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}
	fmt.Printf("Deleted %d recovery escrow records older than %d days.\n", deleted, days)
	return true
}

func (c *CLI) exportAudit(ctx context.Context, args []string) bool {
	if c.audit == nil {
		return c.fail("ERROR: audit repository not available\n")
	}

	filter := repository.AuditFilter{
		UserID:    getFlag(args, "--user-id"),
		EventType: getFlag(args, "--event-type"),
		Limit:     1000,
	}

	if s := getFlag(args, "--since"); s != "" {
		t, err := time.Parse("2006-01-02", s)
		if err != nil {
			return c.fail("ERROR: invalid --since date (use YYYY-MM-DD): %v\n", err)
		}
		filter.Since = &t
	}
	if s := getFlag(args, "--until"); s != "" {
		t, err := time.Parse("2006-01-02", s)
		if err != nil {
			return c.fail("ERROR: invalid --until date (use YYYY-MM-DD): %v\n", err)
		}
		filter.Until = &t
	}
	if s := getFlag(args, "--limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			return c.fail("ERROR: --limit must be a positive integer\n")
		}
		filter.Limit = n
	}

	entries, err := c.audit.Query(ctx, filter)
	if err != nil {
		return c.fail("ERROR: %v\n", err)
	}

	enc := json.NewEncoder(os.Stdout)
	for _, e := range entries {
		enc.Encode(e) // #nosec G104 -- stdout write errors are non-actionable
	}
	return true
}

func getFlag(args []string, flag string) string {
	for i, arg := range args {
		if arg == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// fail prints a message to stderr and marks the command failed, returning true
// because the command was still recognized -- that is what Run's bool means.
//
// Every error path in this file went through a bare Fprintf and return true, so
// the message reached the operator and the exit status did not.
func (c *CLI) fail(format string, a ...any) bool {
	fmt.Fprintf(os.Stderr, format, a...)
	c.failed = true
	return true
}

// Failed reports whether the command Run handled reported an error. Meaningful
// only when Run returned true.
func (c *CLI) Failed() bool { return c.failed }

// exitProcess terminates the process when admin authentication fails. It is a
// variable so tests can observe the denial without killing the test binary;
// production never reassigns it, and a replacement must not return.
var exitProcess = os.Exit

// hashPassword is the Argon2id hasher used for generated credentials. It is a
// variable so tests can drive the hashing-failure paths, which are otherwise
// only reachable when the process-wide argon2 semaphore is saturated.
// Production never reassigns it.
var hashPassword = vaultcrypto.HashPassword
