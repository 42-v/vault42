// Package main is the entry point for the Vault Admin Gateway — a local-only
// mTLS binary for RBAC-protected admin operations. It binds to loopback,
// requires client certificates, and enforces role-based permissions.
package main

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/42-v/vault42/internal/adminapi"
	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/config"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/httputil"
	"github.com/42-v/vault42/internal/keystore"
	"github.com/42-v/vault42/internal/migrate"
	"github.com/42-v/vault42/internal/repository/postgres"
	"github.com/42-v/vault42/internal/seed"
	"github.com/42-v/vault42/internal/service"
)

// Build stamps, set at link time with -ldflags -X. The defaults below are what
// an unstamped local build reports, so a binary claiming "dev" did not come off
// the release pipeline. They are printed by --version and nowhere else.
var (
	// Version is the release version this binary was built from.
	Version = "dev"
	// GitCommit is the commit SHA this binary was built from.
	GitCommit = "unknown"
	// BuildTime is the UTC timestamp of the build.
	BuildTime = "unknown"
)

// sanitizeDBError strips connection-URL credentials from an error before it
// reaches a log.
//
// It delegates to httputil.RedactDSN rather than carrying a pattern of its own.
// This file used to hold a private copy of that regex, as did cmd/vault, which
// is exactly the drift RedactDSN's doc comment says the helper exists to
// prevent: an improvement to the shared pattern reached cmd/recover and left
// both copies behind, silently, with the whole suite green. The name stays
// because it is what this binary's call sites and tests use; the behavior now
// has one definition. tests/spec/dsn_redaction_drift_test.go fails the build if
// a private copy reappears.
func sanitizeDBError(err error) error {
	return httputil.RedactDSN(err)
}

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)

	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("vault-admin-gateway %s (commit: %s, built: %s)\n", Version, GitCommit, BuildTime)
		return
	}

	ctx := context.Background()

	cfg, err := LoadConfig()
	if err != nil {
		log.Fatalf("admin-gateway: config error: %v", err)
	}

	log.Printf("admin-gateway: listen=%s tls=mTLS db=%s:%s/%s",
		cfg.ListenAddr, cfg.DBHost, cfg.DBPort, cfg.DBName)

	// Run migrations if enabled (using vault_mig role for DDL)
	if cfg.AutoMigrate {
		migPassword := ""
		if pw, err := loadSecret("DB_MIG_PASSWORD"); err == nil {
			migPassword = pw
		}
		migURL := postgresURL("vault_mig", migPassword, cfg.DBHost, cfg.DBPort, cfg.DBName, cfg.DBSSLMode)
		migConn, err := pgx.Connect(ctx, migURL)
		if err != nil {
			log.Fatalf("admin-gateway: migration connect error: %v", sanitizeDBError(err))
		}
		if err := migrate.Run(ctx, migConn, "migrations"); err != nil {
			log.Fatalf("admin-gateway: migration error: %v", err)
		}
		_ = migConn.Close(ctx)
		log.Println("admin-gateway: migrations complete")
	}

	// Connect to PostgreSQL (vault_admin role)
	db, err := postgres.NewWithOptions(ctx, cfg.DatabaseURL(), postgres.Options{
		MaxConns:         cfg.DBMaxConns,
		StatementTimeout: cfg.DBStatementTimeout,
		LockTimeout:      cfg.DBLockTimeout,
	})
	if err != nil {
		log.Fatalf("admin-gateway: database error: %v", sanitizeDBError(err))
	}
	defer db.Close()

	// Initialize repositories
	adminUserRepo := postgres.NewAdminUserRepo(db)
	adminSessionRepo := postgres.NewAdminSessionRepo(db)
	userRepo := postgres.NewUserRepo(db)
	clientRepo := postgres.NewClientRepo(db)
	auditRepo := postgres.NewAuditRepo(db)
	adminConfigRepo := postgres.NewAdminConfigRepo(db)
	// Repositories used by the account-erasure cascade (DELETE /admin/users/{id}).
	refreshTokenRepo := postgres.NewRefreshTokenRepo(db)
	deviceRepo := postgres.NewDeviceRepo(db)
	socialAccountRepo := postgres.NewSocialAccountRepo(db)
	pwHistoryRepo := postgres.NewPasswordHistoryRepo(db)
	totpRepo := postgres.NewTOTPRepo(db)
	webauthnRepo := postgres.NewWebAuthnRepo(db)
	backupCodeRepo := postgres.NewBackupCodeRepo(db)
	identityRepo := postgres.NewIdentityRepo(db)
	blobRepo := postgres.NewBlobRepo(db)
	recoveryRepo := postgres.NewAccountRecoveryRepo(db)

	// Initialize audit logger
	auditLogger := audit.NewLogger(auditRepo, 0)
	defer auditLogger.Close(ctx)

	// Seed admin users from JSON file (idempotent — skips existing).
	//
	// Before EnsureFirstAdmin, not after. In the other order a deployment that
	// declares its admins in VAULT_SEED_FILE still got the bootstrap account
	// first: a super_admin named "admin" that nobody asked for, protected by a
	// password alone until somebody enrolls TOTP on it, and with no route that
	// can change that password. With the seed applied first the table is not
	// empty, so EnsureFirstAdmin records the bootstrap marker and creates
	// nothing.
	if cfg.File != "" {
		sf, err := seed.Load(cfg.File)
		if err != nil {
			log.Printf("admin-gateway: seed load error: %v", err)
		} else {
			if err := seed.RunAdmins(ctx, sf, adminUserRepo, adminConfigRepo, cfg.Pepper); err != nil {
				log.Printf("admin-gateway: seed error: %v", err)
			}
		}
	}

	// First boot: create super_admin if none exist
	if err := adminapi.EnsureFirstAdmin(ctx, adminUserRepo, adminConfigRepo, cfg.Pepper); err != nil {
		log.Printf("admin-gateway: first admin creation error: %v", err)
	}

	// Working copies of the key material, taken BEFORE anything consumes it.
	//
	// Every consumer below retains the slice it is handed (keystore.New, the auth
	// handler, the API handler, the identity service all just store the header),
	// and config.ZeroBytes(cfg.MasterKey) wipes the config's backing array in place
	// at the end of setup. A consumer handed cfg.MasterKey directly would be left
	// holding 32 zero bytes — still a valid AES-256 key length, so it would encrypt
	// and decrypt consistently against itself while the at-rest protection was
	// silently gone: admin TOTP secrets, and the JWT signing keys the gateway wraps
	// on rotation. Pass these copies; never cfg.MasterKey.
	masterKey := append([]byte(nil), cfg.MasterKey...)

	// ks stays nil in file mode, which makes the key routes answer 503.
	var ks *keystore.KeyStore
	if cfg.KeyRotationDB {
		ks = openKeyStore(ctx, db.Pool, masterKey, auditLogger)
		ks.StartRefreshLoop(ctx, 60*time.Second)
		defer ks.Stop()
	}

	// Reap expired admin sessions on a timer so the table does not accumulate
	// spent rows and their token hash, IP and user-agent. Stop blocks on return,
	// after the server has shut down, so the sweep cannot outlive the pool.
	sessionReaper := service.NewAdminSessionRetention(adminSessionRepo)
	sessionReaper.Start(ctx)
	defer sessionReaper.Stop()

	// Create handlers
	authHandler := adminapi.NewAuthHandler(
		adminUserRepo, adminSessionRepo, auditLogger,
		masterKey, cfg.Pepper, cfg.SessionTTL, cfg.MaxFailed, cfg.LockoutDur,
	)

	// refreshTokenRepo, not nil. It is built above and was already being handed
	// to the seeding path; passing nil here left POST /admin/users/{id}/lock
	// dereferencing it, so the lock committed and the request then panicked into
	// a 500 with the user's sessions still alive and no audit row written.
	apiHandler := adminapi.NewHandler(
		userRepo, clientRepo, refreshTokenRepo, auditRepo,
		adminUserRepo, adminSessionRepo, adminConfigRepo,
		ks, auditLogger, masterKey, cfg.Pepper,
	)
	apiHandler.SetAppRoleRepo(postgres.NewAppRoleRepo(db))
	// The second-factor stores, for POST /admin/users/{id}/reset-mfa and for
	// the second-factor lock POST /admin/users/{id}/unlock clears.
	apiHandler.SetMFARepos(totpRepo, webauthnRepo, backupCodeRepo, postgres.NewMFALockoutRepo(db))
	apiHandler.SetConfigKeyAllowlist(cfg.ConfigKeyAllowlist)
	apiHandler.SetEmailRepos(
		postgres.NewEmailBrandingRepo(db),
		postgres.NewEmailTemplateRepo(db),
		envInt("VAULT_MAX_EMAIL_TEMPLATE_SIZE", 65536),
	)

	// Wire the account-erasure service (DELETE /admin/users/{id}). It needs the
	// HMAC secret to derive identity/blob pseudonyms; without it the endpoint
	// stays disabled (returns 503). The recovery public key is optional — absent
	// means erasure proceeds but is not recoverable.
	if len(cfg.HMACSecret) > 0 {
		// The secret being present is not the same as it being the right one.
		// Every store this cascade clears by subject — identity.profiles,
		// objects.blobs, objects.service_documents — is keyed by a pseudonym
		// HMAC'd under it, so a gateway configured with a different secret than
		// the vault plane deletes by strings no row ever carried: zero rows
		// cleared, no error, an AccountErased audit row, and the subject's data
		// still in the database. An Article 17 request answered with nothing.
		//
		// Fatal, not degraded. Refusing the whole gateway is the loud failure a
		// silent under-erasure was not, and it is also the earlier one: the
		// cascade tombstones the account and destroys its tokens BEFORE it
		// reaches the pseudonym-keyed stores, so a check that fired mid-erasure
		// would abort a deletion it had already half-performed. An unanswerable
		// store is reported instead — the gateway's contract against a database
		// whose schema is not ready is to log and keep serving, and a cascade
		// running against that database fails loudly on its own.
		verifyPlaneAgreement(ctx, adminConfigRepo, cfg.HMACSecret, auditLogger)

		var recoveryPub *rsa.PublicKey
		if len(cfg.RecoveryPublicKeyPEM) > 0 {
			recoveryPub, err = vaultcrypto.LoadRSAPublicKeyPEM(cfg.RecoveryPublicKeyPEM)
			if err != nil {
				fatalAfterDrain(ctx, auditLogger, "admin-gateway: failed to load recovery public key: %v", err)
			}
		}
		erasureSvc := service.NewErasureService(
			userRepo, identityRepo, blobRepo, deviceRepo, socialAccountRepo,
			pwHistoryRepo, refreshTokenRepo, totpRepo, webauthnRepo, backupCodeRepo,
			recoveryRepo, auditLogger, recoveryPub, cfg.HMACSecret,
		)
		// Documents other services filed about the user are personal data under
		// Art. 4(1) whoever authored them, so the cascade has to reach them. This
		// call was missing, and its absence was invisible from here: the erasure
		// returned success and wrote an AccountErased audit row while every
		// service document survived. migrations/014_service_documents.sql grants
		// vault_admin SELECT and DELETE on the table for this exact cascade, so
		// the privilege was provisioned for a wiring that did not exist.
		//
		// DELETE /admin/users/{id} is how an Art. 17 request is normally actioned,
		// which made this the path that mattered most.
		erasureSvc.SetServiceDocs(postgres.NewServiceDocumentRepo(db))
		// The countries an account has signed in from are location data about a
		// person. migrations/028 assumed its ON DELETE CASCADE erased them; the
		// user row is tombstoned rather than deleted, so nothing did. The cascade
		// reaches the table through auth.erase_login_countries() (migration 030),
		// which both planes may execute.
		erasureSvc.SetLoginCountries(postgres.NewLoginCountryRepo(db))
		erasureSvc.SetMFALockouts(postgres.NewMFALockoutRepo(db))
		apiHandler.SetErasureService(erasureSvc)
		// Same master key + HMAC secret as vault42 itself, so the pseudonym and
		// the profile ciphertext an import writes are readable by the main server.
		//
		apiHandler.SetIdentityService(service.NewIdentityService(identityRepo, masterKey, cfg.HMACSecret))
	} else {
		log.Println("admin-gateway: HMAC_SECRET_FILE not set — account erasure endpoint disabled")
	}

	router := adminapi.NewRouter(authHandler, apiHandler, adminapi.RouterOpts{
		DevMode:    cfg.DevMode,
		Killswitch: cfg.Killswitch,
		AuditRepo:  auditRepo,
	})

	// Load mTLS configuration
	clientCA, err := os.ReadFile(cfg.ClientCAFile)
	if err != nil {
		fatalAfterDrain(ctx, auditLogger, "admin-gateway: failed to read client CA: %v", err)
	}
	clientCAPool := x509.NewCertPool()
	if !clientCAPool.AppendCertsFromPEM(clientCA) {
		fatalAfterDrain(ctx, auditLogger, "%s", "admin-gateway: failed to parse client CA certificate")
	}

	// Zero master key from config after passing to handlers
	config.ZeroBytes(cfg.MasterKey)

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientCAPool,
	}

	// Peer identity pinning and revocation (AR-9). ClientCAs above answers only
	// "did our CA sign this"; without the policy below, every certificate that CA
	// ever issued reaches POST /admin/login.
	//
	// Installed unconditionally: the extended-key-usage check applies whether or
	// not an allowlist or a CRL is configured, because the unpinned gateway is
	// the one where its own server certificate was an accepted client
	// certificate.
	tlsCfg.VerifyConnection = newClientIdentityPolicy(ctx, auditLogger, cfg, clientCA).verifyConnection

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           router,
		TLSConfig:         tlsCfg,
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	// Graceful shutdown
	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGTERM)

	go func() {
		log.Printf("admin-gateway: listening on %s (mTLS, loopback-only)", cfg.ListenAddr)
		if err := srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("admin-gateway: listen error: %v", err)
		}
	}()

	<-done
	log.Println("admin-gateway: shutting down...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("admin-gateway: shutdown error: %v", err)
	}

	log.Println("admin-gateway: stopped")
}

// fatalAfterDrain flushes the audit buffer and then exits.
//
// log.Fatalf calls os.Exit, which runs no deferred function, including the
// auditLogger.Close deferred at startup. Every audit row buffered up to the
// moment of the failure would leave with the process, and a gateway dying
// during startup is exactly when the record of what it managed to do matters.
//
// It is a function rather than four copies so an unreachable call site costs one
// statement instead of two. Three of the four sites are reachable and cover this
// body, which leaves only the genuinely unreachable one to exclude.
func fatalAfterDrain(ctx context.Context, auditLogger *audit.Logger, format string, v ...any) {
	_ = auditLogger.Close(ctx)
	log.Fatalf(format, v...) //nolint:gocritic // exitAfterDefer is intentional; we drained above
}

// verifyPlaneAgreement refuses to serve when this plane's HMAC_SECRET disagrees
// with the one the vault plane already claimed.
//
// Fatal, not degraded. Refusing the whole gateway is the loud failure a silent
// under-erasure was not, and it is also the earlier one: the cascade tombstones
// the account and destroys its tokens BEFORE it reaches the pseudonym-keyed
// stores, so a check that fired mid-erasure would abort a deletion it had
// already half-performed. An unanswerable store is reported instead -- the
// gateway's contract against a database whose schema is not ready is to log and
// keep serving, and a cascade running against that database fails loudly on its
// own.
func verifyPlaneAgreement(ctx context.Context, store config.CrossPlaneConfigStore, secret []byte, auditLogger *audit.Logger) {
	if err := config.VerifyHMACPlaneAgreement(ctx, store, secret); err != nil {
		if errors.Is(err, config.ErrHMACPlaneMismatch) {
			fatalAfterDrain(ctx, auditLogger, "admin-gateway: %v", err)
		}
		log.Printf("admin-gateway: WARNING: %v; erasure agreement with the vault plane is unverified", err)
	}
}

// openKeyStore returns the database key store the /admin/keys routes act on. Those
// routes only exist when the vault signs from it: in file mode nothing signs with that
// store, so listing, rotating and revoking there acted on a key with no bearing on
// anything and reported success.
//
// It reads the store and never creates a key. EnsureKey here used to beat the vault to
// it, so the vault found a key already present and never imported SIGNING_KEY_FILE.
func openKeyStore(ctx context.Context, pool *pgxpool.Pool, masterKey []byte, auditLogger *audit.Logger) *keystore.KeyStore {
	ks, err := keystore.New(pool, masterKey, time.Hour)
	if err != nil {
		fatalAfterDrain(ctx, auditLogger, "admin-gateway: keystore init: %v", err)
	}
	// Not fatal, and an empty store is not an error: the refresh loop picks up what the
	// vault writes, and this gateway may well have started first.
	if err := ks.Refresh(ctx); err != nil {
		log.Printf("admin-gateway: keystore refresh error: %v", err)
	}
	return ks
}
