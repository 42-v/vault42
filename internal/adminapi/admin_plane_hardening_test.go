package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/config"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/tests/mocks"
)

// ---------------------------------------------------------------------------
// ADM-3 / R2-ADM2-5: PUT and DELETE /admin/config/{key}
// ---------------------------------------------------------------------------

func configHandler(store *storingAdminConfig) *Handler {
	return &Handler{adminConfig: store, auditLog: audit.NewLogger(&mocks.MockAuditRepo{}, 0)}
}

func putConfig(h *Handler, key, value string) *httptest.ResponseRecorder {
	r := withActor(jsonReq(http.MethodPut, "/admin/config/x", `{"value":"`+value+`"}`))
	r.SetPathValue("key", key)
	rec := httptest.NewRecorder()
	h.UpdateConfig(rec, r)
	return rec
}

func deleteConfig(h *Handler, key string) *httptest.ResponseRecorder {
	r := withActor(httptest.NewRequest(http.MethodDelete, "/admin/config/x", nil))
	r.SetPathValue("key", key)
	rec := httptest.NewRecorder()
	h.DeleteConfig(rec, r)
	return rec
}

// The three rows vault42 keeps for itself in auth.admin_config. Overwriting
// hmac_secret_fingerprint stopped the vault and the gateway from booting,
// deleting it disarmed the cross-plane check, admin_token_hash is a credential
// and first_admin_bootstrapped_at is the once-only bootstrap marker. A
// config:write session could do all of it through these two routes.
func TestConfigWrite_InternalKeysAreRefused(t *testing.T) {
	for _, key := range []string{"admin_token_hash", config.HMACFingerprintKey, firstAdminMarkerKey} {
		t.Run(key, func(t *testing.T) {
			store := newStoringAdminConfig()
			store.values[key] = "original"
			h := configHandler(store)
			// Naming the key on the operator allowlist must not open it.
			h.SetConfigKeyAllowlist([]string{key, "*", "hmac_*", "first_*", "admin_*"})

			if rec := putConfig(h, key, "r2-overwritten"); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "reserved_key") {
				t.Errorf("PUT: status = %d body = %s, want 403 reserved_key", rec.Code, rec.Body.String())
			}
			if rec := deleteConfig(h, key); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "reserved_key") {
				t.Errorf("DELETE: status = %d body = %s, want 403 reserved_key", rec.Code, rec.Body.String())
			}
			if got := store.values[key]; got != "original" {
				t.Errorf("the row was changed to %q", got)
			}
		})
	}
}

func TestConfigWrite_OnlyAllowlistedKeysAreWritable(t *testing.T) {
	t.Run("default allowlist is the ops. namespace", func(t *testing.T) {
		store := newStoringAdminConfig()
		h := configHandler(store)
		if rec := putConfig(h, "ops.maintenance_banner", "on"); rec.Code != http.StatusOK {
			t.Fatalf("PUT ops.maintenance_banner: status = %d, want 200", rec.Code)
		}
		if rec := putConfig(h, "feature_flag", "on"); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "key_not_allowed") {
			t.Errorf("PUT feature_flag: status = %d body = %s, want 403 key_not_allowed", rec.Code, rec.Body.String())
		}
		if _, written := store.values["feature_flag"]; written {
			t.Error("a key outside the allowlist was written")
		}
		if rec := deleteConfig(h, "ops.maintenance_banner"); rec.Code != http.StatusOK {
			t.Errorf("DELETE ops.maintenance_banner: status = %d, want 200", rec.Code)
		}
	})

	t.Run("an operator allowlist replaces the default", func(t *testing.T) {
		h := configHandler(newStoringAdminConfig())
		h.SetConfigKeyAllowlist([]string{"feature_flag", "site.*"})
		for key, want := range map[string]int{
			"feature_flag":  http.StatusOK,
			"site.banner":   http.StatusOK,
			"feature_flag2": http.StatusForbidden,
			"ops.banner":    http.StatusForbidden,
		} {
			if rec := putConfig(h, key, "v"); rec.Code != want {
				t.Errorf("PUT %s: status = %d, want %d", key, rec.Code, want)
			}
		}
	})

	// DELETE had no key validation at all and answered 200 "deleted" for this.
	t.Run("DELETE validates the key shape", func(t *testing.T) {
		store := newStoringAdminConfig()
		h := configHandler(store)
		if rec := deleteConfig(h, " not a valid key\n"); rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", rec.Code)
		}
	})
}

// ---------------------------------------------------------------------------
// R2-ADM2-3: admin lockout
// ---------------------------------------------------------------------------

// The counter was reset by a successful login and by nothing else, and a locked
// admin cannot log in. After the first lock it sat at the threshold, so one
// wrong password per lockout period, from any client certificate, re-locked the
// account for good.
func TestAdminLogin_OneFailureAfterAnExpiredLockDoesNotRelock(t *testing.T) {
	for _, tt := range []struct {
		name    string
		errIncr error
	}{
		{"counter write works", nil},
		// The case where the counter write fails is no longer a fallback count:
		// since V42C-20 the attempt is reserved before the check and refused
		// when it cannot be (TestAdminLogin_ABrokenCounterRefusesWithoutChecking).
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo := newFakeAdminRepo()
			admin := seedAdmin(t, repo, "root", "the-real-admin-password")
			expired := time.Now().Add(-time.Minute)
			admin.FailedLoginCount, admin.LockedUntil = 5, &expired
			repo.failed[admin.ID] = 5
			repo.errIncr = tt.errIncr

			h := NewAuthHandler(repo, newFakeSessionRepo(), testAuditLog(), make([]byte, 32), "", time.Hour, 5, 30*time.Minute)
			rec := httptest.NewRecorder()
			h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"wrong-password"}`))
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}

			if locked := repo.users[admin.ID].LockedUntil; locked != nil && locked.After(time.Now()) {
				t.Fatal("a single wrong password after the lock expired locked the account again: " +
					"one request per lockout period keeps any admin out indefinitely")
			}

			// And the real admin gets back in.
			rec = httptest.NewRecorder()
			h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"the-real-admin-password"}`))
			if rec.Code != http.StatusOK {
				t.Fatalf("correct password after the expired lock: status = %d, want 200", rec.Code)
			}
		})
	}
}

// The lock itself still works: the threshold is reached again from a fresh
// count, so guessing is not unlimited after the first lock.
func TestAdminLogin_LockoutStillFiresFromAFreshCountAfterExpiry(t *testing.T) {
	repo := newFakeAdminRepo()
	admin := seedAdmin(t, repo, "root", "the-real-admin-password")
	expired := time.Now().Add(-time.Minute)
	admin.FailedLoginCount, admin.LockedUntil = 3, &expired
	repo.failed[admin.ID] = 3

	h := NewAuthHandler(repo, newFakeSessionRepo(), testAuditLog(), make([]byte, 32), "", time.Hour, 3, 30*time.Minute)
	for i := 1; i <= 3; i++ {
		h.Login(httptest.NewRecorder(), jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"wrong-password"}`))
		locked := repo.users[admin.ID].LockedUntil
		isLocked := locked != nil && locked.After(time.Now())
		if want := i == 3; isLocked != want {
			t.Fatalf("after %d failure(s): locked = %v, want %v", i, isLocked, want)
		}
	}
}

func TestUnlockAdmin(t *testing.T) {
	newHandler := func(repo *fakeAdminRepo) *Handler {
		return newTestHandler(repo, nil, nil, nil)
	}
	post := func(h *Handler, id string) *httptest.ResponseRecorder {
		r := withActor(httptest.NewRequest(http.MethodPost, "/admin/admins/"+id+"/unlock", nil))
		r.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h.UnlockAdmin(rec, r)
		return rec
	}

	t.Run("lifts the lock and clears the counter", func(t *testing.T) {
		repo := newFakeAdminRepo()
		until := time.Now().Add(30 * time.Minute)
		repo.users["a1"] = &model.AdminUser{ID: "a1", Username: "ops", FailedLoginCount: 6, LockedUntil: &until}
		repo.failed["a1"] = 6

		if rec := post(newHandler(repo), "a1"); rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
		}
		if got := repo.users["a1"]; got.LockedUntil != nil || got.FailedLoginCount != 0 {
			t.Errorf("after unlock: locked_until = %v, failed_login_count = %d", got.LockedUntil, got.FailedLoginCount)
		}
	})

	t.Run("an unknown admin is 404, not an audited unlock of nobody", func(t *testing.T) {
		if rec := post(newHandler(newFakeAdminRepo()), "missing"); rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
	})
}

// resetRefusingAdminRepo is a fakeAdminRepo whose counter reset fails.
type resetRefusingAdminRepo struct{ *fakeAdminRepo }

func (resetRefusingAdminRepo) ResetFailedLogin(context.Context, string) error {
	return errors.New("update failed")
}

// An unlock that cannot read the admin or write the reset is not reported as
// done, and neither is one that names no admin.
func TestUnlockAdmin_RefusesWhatItCannotDo(t *testing.T) {
	locked := func() *fakeAdminRepo {
		repo := newFakeAdminRepo()
		until := time.Now().Add(30 * time.Minute)
		repo.users["a1"] = &model.AdminUser{ID: "a1", Username: "ops", FailedLoginCount: 6, LockedUntil: &until}
		return repo
	}
	unreadable := locked()
	unreadable.errGetByID = errors.New("database unavailable")

	for name, tc := range map[string]struct {
		repo   repository.AdminUserRepository
		id     string
		status int
	}{
		"no id":           {locked(), "", http.StatusBadRequest},
		"read fails":      {unreadable, "a1", http.StatusInternalServerError},
		"reset not saved": {resetRefusingAdminRepo{locked()}, "a1", http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			var audited int
			h := newTestHandler(tc.repo, nil, nil, nil)
			h.auditLog = audit.NewLogger(&mocks.MockAuditRepo{InsertFn: func(context.Context, *model.AuditEntry) error {
				audited++
				return nil
			}}, 0)
			r := withActor(httptest.NewRequest(http.MethodPost, "/admin/admins/"+tc.id+"/unlock", nil))
			r.SetPathValue("id", tc.id)
			rec := httptest.NewRecorder()

			h.UnlockAdmin(rec, r)

			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.status, rec.Body.String())
			}
			if audited != 0 {
				t.Errorf("wrote %d audit row(s) for an unlock that did not happen", audited)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// R2-ADM2-4: sessions opened before TOTP enrolment
// ---------------------------------------------------------------------------

// SessionAuth reads totp_verified off the account, not off the session. A
// session opened with the password alone (which is every session of an account
// that has not enrolled yet) could reach nothing but TOTP setup, until the
// account's owner enrolled in a session of their own, at which point it held
// full authority. Enrolment now ends every session but the one that proved
// possession of the authenticator.
func TestTOTPVerify_RevokesTheAccountsOtherSessions(t *testing.T) {
	repo := newFakeAdminRepo()
	sessions := newFakeSessionRepo()
	key := make([]byte, 32)
	secret := "JBSWY3DPEHPK3PXP"
	a := &model.AdminUser{ID: "a1", Username: "ops"}
	enc, _ := encryptTOTPSecret(secret, key, a.ID)
	a.TOTPSecretEnc = enc
	repo.users[a.ID] = a
	repo.users["b1"] = &model.AdminUser{ID: "b1", Username: "other", TOTPVerified: true}

	live := time.Now().Add(time.Hour)
	own := &model.AdminSession{ID: "s-owner", AdminID: "a1", TokenHash: hashSessionToken("tok-owner"), ExpiresAt: live}
	sessions.sessions["s-owner"] = own
	sessions.sessions["s-intruder"] = &model.AdminSession{ID: "s-intruder", AdminID: "a1", TokenHash: hashSessionToken("tok-intruder"), ExpiresAt: live}
	sessions.sessions["s-other-admin"] = &model.AdminSession{ID: "s-other-admin", AdminID: "b1", TokenHash: hashSessionToken("tok-b"), ExpiresAt: live}

	code, _ := vaultcrypto.GenerateTOTPCode(secret, time.Now())
	h := newTestAuth(repo, sessions)
	r := jsonReq(http.MethodPost, "/admin/admins/me/totp/verify", `{"code":"`+code+`"}`)
	r = r.WithContext(WithAdmin(WithSession(r.Context(), own), a))
	rec := httptest.NewRecorder()
	h.TOTPVerify(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
	}

	// What the intruder's token is worth now, asked of the real gate.
	gate := sessionAuthHandler(sessions, repo)
	for token, want := range map[string]int{
		"tok-intruder": http.StatusUnauthorized,
		"tok-owner":    http.StatusOK,
		"tok-b":        http.StatusOK,
	} {
		rec := httptest.NewRecorder()
		gate.ServeHTTP(rec, authedRequest(token))
		if rec.Code != want {
			t.Errorf("%s after enrolment: status = %d, want %d", token, rec.Code, want)
		}
	}
}

// listRefusingSessions is a session store whose listing fails.
type listRefusingSessions struct{ *fakeSessionRepo }

func (listRefusingSessions) ListByAdmin(context.Context, string) ([]*model.AdminSession, error) {
	return nil, errors.New("list failed")
}

// An enrolment whose sweep of the earlier sessions did not complete answers 500
// and is logged: the sessions it could not end may still be live.
func TestTOTPVerify_ASweepThatFailsIsReported(t *testing.T) {
	for name, tc := range map[string]struct {
		wrap func(*fakeSessionRepo) repository.AdminSessionRepository
		err  string
	}{
		"list": {
			wrap: func(s *fakeSessionRepo) repository.AdminSessionRepository { return listRefusingSessions{s} },
			err:  "list failed",
		},
		"revoke": {
			wrap: func(s *fakeSessionRepo) repository.AdminSessionRepository {
				return &fakeSessionRepoWithErr{fakeSessionRepo: s, errRevoke: errors.New("revoke failed")}
			},
			err: "revoke failed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newFakeAdminRepo()
			sessions := newFakeSessionRepo()
			secret := "JBSWY3DPEHPK3PXP"
			a := &model.AdminUser{ID: "a1", Username: "ops"}
			enc, _ := encryptTOTPSecret(secret, make([]byte, 32), a.ID)
			a.TOTPSecretEnc = enc
			repo.users[a.ID] = a
			live := time.Now().Add(time.Hour)
			own := &model.AdminSession{ID: "s-owner", AdminID: "a1", TokenHash: hashSessionToken("tok-owner"), ExpiresAt: live}
			sessions.sessions["s-owner"] = own
			sessions.sessions["s-earlier"] = &model.AdminSession{ID: "s-earlier", AdminID: "a1", TokenHash: hashSessionToken("tok-earlier"), ExpiresAt: live}
			logs := captureAdminLog(t)

			code, _ := vaultcrypto.GenerateTOTPCode(secret, time.Now())
			h := newTestAuth(repo, tc.wrap(sessions))
			r := jsonReq(http.MethodPost, "/admin/admins/me/totp/verify", `{"code":"`+code+`"}`)
			r = r.WithContext(WithAdmin(WithSession(r.Context(), own), a))
			rec := httptest.NewRecorder()
			h.TOTPVerify(rec, r)

			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500, body=%s", rec.Code, rec.Body.String())
			}
			want := "admin-gateway: TOTP enrolled for ops but its earlier sessions could not be revoked: " + tc.err
			if !strings.Contains(logs.String(), want) {
				t.Fatalf("log does not carry %q: %q", want, logs.String())
			}
		})
	}
}

// EnsureFirstAdmin with a seeded admin already in the table mints nothing: the
// gateway now applies VAULT_SEED_FILE before it calls this (see
// cmd/admin-gateway), so a deployment that declares its admins does not also
// get a password-only super_admin named "admin".
func TestEnsureFirstAdmin_CreatesNothingWhenAnAdminWasSeeded(t *testing.T) {
	firstBootSink(t)
	repo := newFakeAdminRepo()
	repo.users["seeded"] = &model.AdminUser{ID: "seeded", Username: "reviewadmin", Role: "super_admin"}
	marker := newStoringAdminConfig()

	if err := EnsureFirstAdmin(context.Background(), repo, marker, ""); err != nil {
		t.Fatalf("EnsureFirstAdmin: %v", err)
	}
	if len(repo.users) != 1 {
		t.Fatalf("admins = %d, want only the seeded one", len(repo.users))
	}
	if marker.values[firstAdminMarkerKey] == "" {
		t.Error("the bootstrap marker was not recorded")
	}
}
