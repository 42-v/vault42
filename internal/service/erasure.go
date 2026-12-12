package service

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/42-v/vault42/internal/audit"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
)

// ErrUserNotFound is returned by DeleteAccount when the target user does not
// exist (or was already erased).
var ErrUserNotFound = errors.New("user not found")

// ErasureService performs GDPR account erasure with key-recoverable escrow.
//
// On deletion it (optionally) seals an encrypted recovery record, then scrubs
// and soft-deletes the user row in the statement that also writes that record
// and the account_erased audit row, then cascade-deletes the user's PII and
// hard-deletes every refresh token. That order is the safety property and not an
// accident; DeleteAccount explains why, and the doc that used to be here had it
// backwards. When a recovery public key is configured the escrow write happens
// FIRST and must succeed: the service fails closed rather than erase a user
// without a recoverable record.
type ErasureService struct {
	users       repository.UserRepository
	identity    repository.IdentityRepository
	blobs       repository.BlobRepository
	devices     repository.DeviceRepository
	social      repository.SocialAccountRepository
	pwHistory   repository.PasswordHistoryRepository
	tokens      repository.RefreshTokenRepository
	totp        repository.TOTPRepository
	webauthn    repository.WebAuthnRepository
	backupCodes repository.BackupCodeRepository
	// recovery is no longer written through: the escrow record travels with the
	// scrub and auth.erase_user_identity() inserts it (migration 046). Kept so the
	// positional constructor's callers did not change in the same commit.
	recovery    repository.AccountRecoveryRepository
	auditLog    *audit.Logger
	recoveryPub *rsa.PublicKey
	hmacSecret  []byte

	// svcDocs is optional and set separately rather than through the constructor,
	// which already carries fourteen positional repositories. Nil when the service
	// document store is disabled, in which case the cascade skips it.
	svcDocs repository.ServiceDocumentRepository

	// loginCountries is attached the same way and for the same reason. Unlike
	// svcDocs there is no deployment in which it is legitimately absent — the
	// table is unconditional — so tests/spec/erasure_cascade_test.go is what holds
	// every production call site to setting it.
	loginCountries repository.LoginCountryRepository

	// mfaLockouts is the durable second-factor failure count (migration 049),
	// attached the same way. Nil skips the step.
	mfaLockouts repository.MFALockoutRepository
}

// SetMFALockouts attaches the second-factor lockout store to the erasure
// cascade. The row holds no personal data beyond the user id it is keyed by,
// but it is keyed by one, and like every other table here its ON DELETE
// CASCADE never fires on a tombstoned account.
func (s *ErasureService) SetMFALockouts(repo repository.MFALockoutRepository) {
	s.mfaLockouts = repo
}

// SetLoginCountries attaches the login-country store to the erasure cascade.
//
// The countries an account has signed in from are location-revealing personal
// data and must go with it. migrations/028 declared ON DELETE CASCADE and
// concluded erasure removed them "automatically with no bespoke cascade step",
// which is not true of a system that tombstones the user row instead of deleting
// it: the referential action never fires. Without this call the store retains
// that data across an erasure that reports success.
func (s *ErasureService) SetLoginCountries(repo repository.LoginCountryRepository) {
	s.loginCountries = repo
}

// SetServiceDocs attaches the service-scoped document store to the erasure
// cascade. Documents written about a user by other services are personal data
// under Art. 4(1) regardless of which service authored them, so erasure must
// reach them; without this the store would silently retain data across an
// erasure that reported success.
func (s *ErasureService) SetServiceDocs(repo repository.ServiceDocumentRepository) {
	s.svcDocs = repo
}

// NewErasureService constructs an ErasureService. recoveryPub may be nil, in
// which case recovery escrow is disabled and erasure still proceeds.
func NewErasureService(
	users repository.UserRepository,
	identity repository.IdentityRepository,
	blobs repository.BlobRepository,
	devices repository.DeviceRepository,
	social repository.SocialAccountRepository,
	pwHistory repository.PasswordHistoryRepository,
	tokens repository.RefreshTokenRepository,
	totp repository.TOTPRepository,
	webauthn repository.WebAuthnRepository,
	backupCodes repository.BackupCodeRepository,
	recovery repository.AccountRecoveryRepository,
	auditLog *audit.Logger,
	recoveryPub *rsa.PublicKey,
	hmacSecret []byte,
) *ErasureService {
	return &ErasureService{
		users: users, identity: identity, blobs: blobs, devices: devices,
		social: social, pwHistory: pwHistory, tokens: tokens,
		totp: totp, webauthn: webauthn, backupCodes: backupCodes, recovery: recovery,
		auditLog: auditLog, recoveryPub: recoveryPub, hmacSecret: hmacSecret,
	}
}

// recoveryPayloadVersion is stamped into every escrowed profile. It is not a
// framing discriminator - crypto.RecoveryBlobFormat does that from the outside,
// before any key is touched - but a statement made INSIDE the sealed and bound
// region about what the plaintext is. cmd/recover refuses a bound record whose
// payload does not claim this version, so a producer that starts writing a
// different shape cannot have it silently parsed as this one.
const recoveryPayloadVersion = 2

// recoveryPayload is the minimal recoverable profile escrowed on deletion. It is
// JSON-marshaled and encrypted; only the offline recovery private key can read it.
//
// UserID is what makes a recovered record self-describing. The escrow row names
// its subject only as an HMAC pseudonym, which the offline tool cannot invert, so
// before this field existed a decrypted profile could not say who it was about:
// it was an email and a display name that the recovery tool attributed to
// whichever row's deleted_at/deleted_by/reason it happened to be sitting next to.
// It is also the value an operator needs to actually restore the account, since
// the scrubbed user row is keyed by exactly this id.
type recoveryPayload struct {
	Version     int       `json:"v"`
	UserID      string    `json:"user_id"`
	Email       string    `json:"email"`
	CreatedAt   time.Time `json:"created_at"`
	Roles       []string  `json:"roles"`
	DisplayName string    `json:"display_name"`
}

// DeleteAccount erases the user identified by userID. deletedBy records who
// initiated it ("self" or "admin:<id>") and reason is a short machine tag
// (e.g. "user_request"). It returns ErrUserNotFound if the user does not exist.
func (s *ErasureService) DeleteAccount(ctx context.Context, userID, deletedBy, reason string) error {
	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("erasure: load user: %w", err)
	}
	if user == nil {
		return ErrUserNotFound
	}

	// The cascade below spans eleven stores and the repositories are pool-backed, so
	// there is no transaction to roll back with: any step can fail with the ones
	// before it already committed. What matters is which side of the failure the
	// account is left on.
	//
	// Escrow, then tombstone, THEN purge. Scrubbing last would mean a mid-cascade
	// failure left a live, still-loginable account whose second factors had already
	// been destroyed — the user locked out of their own account, and nothing erased.
	// Tombstoning first inverts that: the account stops authenticating before any
	// PII is touched, so a failure leaves it dead-but-not-yet-fully-purged, and the
	// deletes below are all idempotent (DELETE ... WHERE user_id), so the operation
	// can simply be run again to finish the job.
	//
	// A re-run of an already-tombstoned account skips the escrow: the row now holds
	// the tombstone email, and escrowing that would overwrite the recovery record
	// with useless data.
	// tombstoned records whether THIS call did the escrow + scrub, or whether it is
	// finishing an erasure a previous, interrupted call had already started.
	tombstoned := !user.Deleted

	if tombstoned {
		// Seal the escrow first, fail closed: when recovery is enabled we must not
		// delete without a recoverable record. A compromised server cannot read this
		// back — it is encrypted to the offline recovery public key.
		var escrow *model.AccountRecovery
		if s.recoveryPub != nil {
			if escrow, err = s.sealEscrow(user, deletedBy, reason); err != nil {
				return err
			}
		}

		// Escrow, audit row and scrub in one statement. auth.erase_user_identity()
		// inserts the escrow record and the account_erased audit row in the same
		// transaction as the tombstone (migration 046), so either all three land or
		// none does, and a statement that reaches the database as this role cannot
		// tombstone an account without them. The real email now lives only in the
		// encrypted recovery log; the row is kept for referential integrity and the
		// account-state gate rejects deleted=true users at login/refresh.
		tombstone := "deleted-" + userID + "@deleted.invalid"
		if err := s.users.SoftDeleteScrub(ctx, userID, tombstone, repository.ErasureRecord{
			DeletedBy: deletedBy, Reason: reason, Escrow: escrow,
		}); err != nil {
			return fmt.Errorf("erasure: scrub user: %w", err)
		}
	}

	// Cascade-delete PII. The identity profile and blobs are keyed by HMAC
	// pseudonyms derived the same way the identity/blob services derive them.
	if err := s.identity.Delete(ctx, s.identityPseudonym(userID)); err != nil {
		return fmt.Errorf("erasure: delete identity: %w", err)
	}
	if err := s.blobs.DeleteAllForPseudonym(ctx, s.blobPseudonym(userID)); err != nil {
		return fmt.Errorf("erasure: delete blobs: %w", err)
	}
	// Service documents are written about the user BY other services and span every
	// owning client, so the delete is keyed by subject rather than by owner.
	// Idempotent like the rest of the cascade, so an interrupted erasure re-runs
	// cleanly. Documents filed under the global sentinel belong to a service rather
	// than a user and carry a different hash, so they are correctly untouched.
	//
	// The delete takes the same per-subject write lock a Put takes, because
	// otherwise it races one. A Put that passed its quota check just before the
	// delete ran can commit its row just after, and the document then belongs to
	// an account that no longer exists, with the erasure having reported success.
	// The window is small and the consequence is an Art. 17 failure, so it is
	// closed rather than accepted.
	//
	// The lock is best-effort in one direction only: a repository that does not
	// implement the serialiser still gets the plain delete, which is the previous
	// behavior, never a skipped delete.
	if s.svcDocs != nil {
		pseudonym := s.svcDocPseudonym(userID)
		deleteDocs := func(ctx context.Context) error {
			return s.svcDocs.DeleteAllForSubject(ctx, pseudonym)
		}
		var err error
		if serializer, ok := s.svcDocs.(SubjectWriteSerializer); ok {
			err = serializer.WithSubjectWriteLock(ctx, pseudonym, deleteDocs)
		} else {
			err = deleteDocs(ctx)
		}
		if err != nil {
			return fmt.Errorf("erasure: delete service documents: %w", err)
		}
	}
	if err := s.devices.DeleteAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("erasure: delete devices: %w", err)
	}
	if err := s.social.DeleteAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("erasure: delete social accounts: %w", err)
	}
	if err := s.pwHistory.DeleteAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("erasure: delete password history: %w", err)
	}

	// Login countries. Same trap as the MFA tables below, and migration 028 walked
	// straight into it: the table declares ON DELETE CASCADE on user_id and its
	// header concludes erasure therefore clears it "automatically with no bespoke
	// cascade step". The user row is never deleted, so it does not. The set of
	// countries an account signed in from is location data about a person, and it
	// survived every erasure between 028 and this line.
	//
	// Guarded like svcDocs so the cascade degrades to its previous behavior
	// rather than panicking if a call site forgets the setter; what actually
	// prevents that is tests/spec/erasure_cascade_test.go, which fails the build
	// when a production ErasureService is built without it.
	if s.loginCountries != nil {
		if err := s.loginCountries.DeleteAllForUser(ctx, userID); err != nil {
			return fmt.Errorf("erasure: delete login countries: %w", err)
		}
	}

	// The second-factor failure count goes with the factors it counted against.
	if s.mfaLockouts != nil {
		if err := s.mfaLockouts.Clear(ctx, userID); err != nil {
			return fmt.Errorf("erasure: delete second-factor lockout: %w", err)
		}
	}

	// MFA authenticators. These hang off user_id with ON DELETE CASCADE, but the
	// user row is scrubbed with an UPDATE and never deleted — the cascade never
	// fires, so they must be removed explicitly or the encrypted TOTP secret, the
	// WebAuthn public keys and the backup-code hashes outlive the erased account.
	if err := s.totp.DeleteByUserID(ctx, userID); err != nil {
		return fmt.Errorf("erasure: delete totp secret: %w", err)
	}
	if err := s.webauthn.DeleteAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("erasure: delete webauthn credentials: %w", err)
	}
	// Purge, not DeleteAllForUser: the latter only marks codes used, which leaves
	// the hash and the user_id in the table.
	if err := s.backupCodes.PurgeAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("erasure: purge backup codes: %w", err)
	}

	// Hard-delete rather than revoke: a revoked row keeps the fingerprint hash and
	// the device reference, and an erased account has no replay left to detect.
	if err := s.tokens.DeleteAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("erasure: delete tokens: %w", err)
	}

	if s.auditLog != nil {
		// The call that tombstoned the account already has its account_erased row:
		// the database wrote it with the scrub, masked address included. Logging it
		// here as well would double it, so only the alert detector hears about it.
		//
		// A re-run of an interrupted erasure did not call the function, so this is
		// its only record. The row already holds the tombstone, so user.Email is
		// "deleted-<id>@deleted.invalid"; masking that and filing it as the erased
		// address would put a fabricated value in the one record an investigator
		// would trust. Say what actually happened instead.
		if tombstoned {
			s.auditLog.Recorded(ctx, audit.AccountErased, userID)
		} else {
			meta := map[string]interface{}{
				"deleted_by": deletedBy,
				"reason":     reason,
				"recovered":  s.recoveryPub != nil,
				"retry":      true,
				"note":       "cascade completed on re-run; address was recorded by the original attempt",
			}
			_ = s.auditLog.Log(ctx, audit.AccountErased, userID, "", "", "", "", "", meta) // #nosec G104 -- audit is best-effort
		}
	}

	return nil
}

// sealEscrow builds one encrypted recovery record. Any failure aborts deletion.
// It does not write the record: auth.erase_user_identity() inserts it in the
// same transaction as the tombstone (migration 046).
//
// The record outlives the erasure on purpose, so it is bounded by time instead:
// VAULT_RECOVERY_RETENTION_DAYS + RecoveryRetention, the same shape as the audit
// log (Art. 5(1)(e)). Do not put anything in the payload that the retention
// horizon would not eventually clear, and keep docs/PRIVACY.md §3.2 in step with
// what recoveryPayload actually carries.
func (s *ErasureService) sealEscrow(user *model.User, deletedBy, reason string) (*model.AccountRecovery, error) {
	// The record id and the pseudonym are drawn BEFORE the payload is sealed,
	// because they are what it is sealed to. The order used to be the other way
	// round, which is how the escrow ended up bound to nothing: the ciphertext
	// existed before anything identifying its row did.
	id, err := vaultcrypto.RandomUUID()
	if err != nil {
		return nil, fmt.Errorf("erasure: recovery record id: %w", err)
	}
	pseudonym := s.recoveryPseudonym(user.ID)

	payload, err := json.Marshal(recoveryPayload{
		Version:     recoveryPayloadVersion,
		UserID:      user.ID,
		Email:       user.Email,
		CreatedAt:   user.CreatedAt,
		Roles:       user.Roles,
		DisplayName: user.DisplayName,
	})
	if err != nil {
		return nil, fmt.Errorf("erasure: marshal recovery payload: %w", err)
	}

	// Bound to (id, pseudonym): the primary key of the row this blob is about to
	// occupy and the pseudonym of its subject. Both are columns cmd/recover reads
	// back, which is what lets the offline tool rebuild the same binding without
	// the HMAC secret and without ever learning the user id in advance.
	//
	// Since migration 046 a second record for the same user is no longer written:
	// the escrow commits with the tombstone or not at all, and the function writes
	// nothing for a row that is already a tombstone. Records written before 046 can
	// still come in pairs. That stays fine: each record has its own id, so each
	// blob is bound to its own row, and the two are not interchangeable even
	// though they describe the same account.
	enc, err := vaultcrypto.EncryptRecovery(s.recoveryPub, payload, vaultcrypto.RecoveryBinding(id, pseudonym))
	if err != nil {
		return nil, fmt.Errorf("erasure: encrypt recovery payload: %w", err)
	}

	return &model.AccountRecovery{
		ID:        id,
		Pseudonym: pseudonym,
		Payload:   enc,
		DeletedAt: time.Now(),
		DeletedBy: deletedBy,
		Reason:    reason,
	}, nil
}

func (s *ErasureService) identityPseudonym(userID string) string {
	return vaultcrypto.HMACSign([]byte(userID+":identity"), s.hmacSecret)
}

func (s *ErasureService) blobPseudonym(userID string) string {
	return vaultcrypto.HMACSign([]byte(userID+":objects"), s.hmacSecret)
}

func (s *ErasureService) recoveryPseudonym(userID string) string {
	return vaultcrypto.HMACSign([]byte(userID+":recovery"), s.hmacSecret)
}

// svcDocPseudonym must derive exactly what DocumentService.SubjectPseudonym
// derives, canonicalisation included. A divergence would not fail loudly: the
// delete would match no rows and the erasure would report success while the
// documents survived.
//
// The fold is what makes this cascade reach a document a service filed under a
// differently-cased spelling of the same user id. Without it those rows sat in a
// namespace the erasure never addressed, and Art. 17 was answered with a lie.
func (s *ErasureService) svcDocPseudonym(userID string) string {
	return vaultcrypto.HMACSign([]byte(CanonicalSubject(userID)+":svcdoc"), s.hmacSecret)
}
