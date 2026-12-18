package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// V42C-7. The admin plane had no way to change an admin's password, while the
// first-boot log line told the operator to rotate the bootstrap one.
// POST /admin/admins/me/password changes the caller's own password on the
// current password plus a current TOTP code, and ends the account's other
// sessions.

const (
	pwChangeOld    = "the-bootstrap-password-0001"
	pwChangeNew    = "a-new-admin-password-of-length"
	pwChangeSecret = "JBSWY3DPEHPK3PXP"
	pwChangeToken  = "session-token-of-the-admin-changing-a-password"
)

type pwChangeFixture struct {
	router   http.Handler
	auth     *AuthHandler
	admins   *fakeAdminRepo
	sessions *fakeSessionRepo
	admin    *model.AdminUser
	entries  *[]*model.AuditEntry
}

// newPWChangeFixture is the real router over an enrolled admin with two live
// sessions: "own", which the request uses, and "other".
func newPWChangeFixture(t *testing.T) *pwChangeFixture {
	t.Helper()
	var entries []*model.AuditEntry
	logger := audit.NewLogger(&mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		cp := *e
		entries = append(entries, &cp)
		return nil
	}}, 0)

	admins := newFakeAdminRepo()
	admin := seedAdmin(t, admins, "operator", pwChangeOld)
	enc, err := encryptTOTPSecret(pwChangeSecret, make([]byte, 32), admin.ID)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	admin.TOTPSecretEnc = enc
	admin.TOTPVerified = true

	sessions := newFakeSessionRepo()
	sessions.sessions["own"] = &model.AdminSession{ID: "own", AdminID: admin.ID, TokenHash: hashSessionToken(pwChangeToken), ExpiresAt: time.Now().Add(time.Hour)}
	sessions.sessions["other"] = &model.AdminSession{ID: "other", AdminID: admin.ID, TokenHash: hashSessionToken("other-token"), ExpiresAt: time.Now().Add(time.Hour)}

	api := newTestHandler(admins, nil, nil, nil)
	api.sessions = sessions
	api.auditLog = logger
	auth := newTestAuth(admins, sessions)
	auth.auditLog = logger
	return &pwChangeFixture{
		router: NewRouter(auth, api, RouterOpts{DevMode: true}), auth: auth,
		admins: admins, sessions: sessions, admin: admin, entries: &entries,
	}
}

func (f *pwChangeFixture) post(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := jsonReq(http.MethodPost, "/admin/admins/me/password", body)
	req.Header.Set("Authorization", "Bearer "+pwChangeToken)
	req.RemoteAddr = "127.0.0.1:5300"
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func currentCode(t *testing.T) string {
	t.Helper()
	code, err := vaultcrypto.GenerateTOTPCode(pwChangeSecret, time.Now())
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	return code
}

func pwBody(current, next, code string) string {
	return `{"current_password":"` + current + `","new_password":"` + next + `","totp_code":"` + code + `"}`
}

func (f *pwChangeFixture) rows(event string) []*model.AuditEntry {
	var out []*model.AuditEntry
	for _, e := range *f.entries {
		if e.EventType == event {
			out = append(out, e)
		}
	}
	return out
}

func TestChangePassword_ChangesItEndsOtherSessionsAndAudits(t *testing.T) {
	f := newPWChangeFixture(t)
	rec := f.post(t, pwBody(pwChangeOld, pwChangeNew, currentCode(t)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "password_changed") {
		t.Fatalf("status = %d body = %s, want 200 password_changed", rec.Code, rec.Body.String())
	}
	if ok, _ := vaultcrypto.VerifyPassword(pwChangeNew, f.admins.users[f.admin.ID].PasswordHash, ""); !ok {
		t.Fatal("the stored hash does not verify the new password")
	}
	if !f.sessions.sessions["other"].Revoked {
		t.Error("the account's other session survived the password change")
	}
	if f.sessions.sessions["own"].Revoked {
		t.Error("the session that changed the password was revoked; it proved both factors")
	}
	rows := f.rows(audit.AdminPasswordChange)
	if len(rows) != 1 || rows[0].Metadata["outcome"] != "changed" || rows[0].UserID != f.admin.ID {
		t.Fatalf("admin_password_change rows = %+v, want one outcome=changed for the admin", rows)
	}
	if len(f.rows("admin_request")) == 0 {
		t.Error("no admin_request row: the route is not behind RecordMutation")
	}
}

func TestChangePassword_RefusesAWrongCurrentPasswordAndCountsIt(t *testing.T) {
	f := newPWChangeFixture(t)
	before := f.admin.PasswordHash
	rec := f.post(t, pwBody("not-the-password-at-all", pwChangeNew, currentCode(t)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "invalid_credentials") {
		t.Fatalf("status = %d body = %s, want 403 invalid_credentials", rec.Code, rec.Body.String())
	}
	if f.admins.users[f.admin.ID].PasswordHash != before {
		t.Fatal("the password changed on a wrong current password")
	}
	if f.admins.failed[f.admin.ID] != 1 {
		t.Errorf("failed count = %d, want 1: a guess through this route must spend the lockout budget", f.admins.failed[f.admin.ID])
	}
	if f.sessions.sessions["other"].Revoked {
		t.Error("a refused change revoked the other session")
	}
	rows := f.rows(audit.AdminPasswordChange)
	if len(rows) != 1 || rows[0].Metadata["outcome"] != "refused" || rows[0].Metadata["reason"] != "wrong_password" {
		t.Fatalf("rows = %+v, want one refused/wrong_password", rows)
	}
}

func TestChangePassword_RefusesAWrongOrReplayedTOTPCode(t *testing.T) {
	f := newPWChangeFixture(t)
	if rec := f.post(t, pwBody(pwChangeOld, pwChangeNew, "000000")); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong code: status = %d, want 403", rec.Code)
	}
	f.admins.users[f.admin.ID].LastTOTPCounter = 1 << 62
	if rec := f.post(t, pwBody(pwChangeOld, pwChangeNew, currentCode(t))); rec.Code != http.StatusForbidden {
		t.Fatalf("replayed code: status = %d, want 403", rec.Code)
	}
	if ok, _ := vaultcrypto.VerifyPassword(pwChangeOld, f.admins.users[f.admin.ID].PasswordHash, ""); !ok {
		t.Fatal("the password changed without a valid code")
	}
	if f.admins.failed[f.admin.ID] != 2 {
		t.Errorf("failed count = %d, want 2", f.admins.failed[f.admin.ID])
	}
}

func TestChangePassword_LockedAccountIsRefused(t *testing.T) {
	f := newPWChangeFixture(t)
	until := time.Now().Add(time.Hour)
	f.admins.users[f.admin.ID].LockedUntil = &until
	rec := f.post(t, pwBody(pwChangeOld, pwChangeNew, currentCode(t)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 while the account is locked", rec.Code)
	}
	if rows := f.rows(audit.AdminPasswordChange); len(rows) != 1 || rows[0].Metadata["reason"] != "account_locked" {
		t.Fatalf("rows = %+v, want one refused/account_locked", rows)
	}
}

func TestChangePassword_BodyChecks(t *testing.T) {
	f := newPWChangeFixture(t)
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"not json":      {`{`, "invalid_request"},
		"missing field": {`{"current_password":"x","new_password":"y"}`, "missing_fields"},
		"too short":     {pwBody(pwChangeOld, "short-password", "123456"), "password_too_short"},
		"unchanged":     {pwBody(pwChangeOld, pwChangeOld, "123456"), "password_unchanged"},
	} {
		rec := f.post(t, tc.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s: status = %d body = %s, want 400 %s", name, rec.Code, rec.Body.String(), tc.want)
		}
	}
	if f.admins.failed[f.admin.ID] != 0 {
		t.Error("a malformed body was charged to the lockout budget")
	}
}

// An unenrolled session cannot reach the route: SessionAuth answers 2fa_required.
func TestChangePassword_UnenrolledSessionIsRefused(t *testing.T) {
	f := newPWChangeFixture(t)
	f.admins.users[f.admin.ID].TOTPVerified = false
	rec := f.post(t, pwBody(pwChangeOld, pwChangeNew, currentCode(t)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "2fa_required") {
		t.Fatalf("status = %d body = %s, want 403 2fa_required", rec.Code, rec.Body.String())
	}
}

// Two changes that verified the same old password: the second finds the hash
// gone and is refused, without being charged as a guess.
func TestChangePassword_StaleHashIsRefused(t *testing.T) {
	f := newPWChangeFixture(t)
	admin := *f.admins.users[f.admin.ID]
	f.admins.users[f.admin.ID].PasswordHash = "$argon2id$changed-by-someone-else"
	r := jsonReq(http.MethodPost, "/admin/admins/me/password", pwBody(pwChangeOld, pwChangeNew, currentCode(t)))
	r = r.WithContext(WithAdmin(WithSession(r.Context(), f.sessions.sessions["own"]), &admin))
	rec := httptest.NewRecorder()
	f.auth.ChangePassword(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if f.admins.failed[f.admin.ID] != 0 {
		t.Error("a lost race was charged to the lockout budget")
	}
	if rows := f.rows(audit.AdminPasswordChange); len(rows) != 1 || rows[0].Metadata["reason"] != "password_changed_concurrently" {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestChangePassword_ServerSideFailures(t *testing.T) {
	call := func(f *pwChangeFixture, admin *model.AdminUser, session *model.AdminSession) *httptest.ResponseRecorder {
		r := jsonReq(http.MethodPost, "/admin/admins/me/password", pwBody(pwChangeOld, pwChangeNew, currentCode(t)))
		ctx := r.Context()
		if session != nil {
			ctx = WithSession(ctx, session)
		}
		if admin != nil {
			ctx = WithAdmin(ctx, admin)
		}
		rec := httptest.NewRecorder()
		f.auth.ChangePassword(rec, r.WithContext(ctx))
		return rec
	}

	f := newPWChangeFixture(t)
	if rec := call(f, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("no admin in context: status = %d, want 401", rec.Code)
	}

	f = newPWChangeFixture(t)
	broken := *f.admins.users[f.admin.ID]
	broken.TOTPSecretEnc = "not-ciphertext"
	if rec := call(f, &broken, f.sessions.sessions["own"]); rec.Code != http.StatusInternalServerError {
		t.Errorf("undecryptable secret: status = %d, want 500", rec.Code)
	}

	f = newPWChangeFixture(t)
	f.admins.errUpdate = errors.New("db down")
	admin := *f.admins.users[f.admin.ID]
	if rec := call(f, &admin, f.sessions.sessions["own"]); rec.Code != http.StatusInternalServerError {
		t.Errorf("update failure: status = %d, want 500", rec.Code)
	}
}

// flakySessionList fails the first `fail` session listings, then answers.
type flakySessionList struct {
	*fakeSessionRepo
	fail  int
	calls int
}

func (f *flakySessionList) ListByAdmin(ctx context.Context, id string) ([]*model.AdminSession, error) {
	f.calls++
	if f.calls <= f.fail {
		return nil, errors.New("db down")
	}
	return f.fakeSessionRepo.ListByAdmin(ctx, id)
}

// The sweep runs after the change has committed, so a failing sweep is never
// a 500: it is retried once, and a second failure is a 200 that says the other
// sessions still stand, in the answer and in the audit row.
func TestChangePassword_AFailedSweepIsRetriedThenReported(t *testing.T) {
	for _, tc := range []struct {
		fail    int
		revoked bool
	}{{fail: 1, revoked: true}, {fail: 2, revoked: false}} {
		f := newPWChangeFixture(t)
		sweep := &flakySessionList{fakeSessionRepo: f.sessions, fail: tc.fail}
		f.auth.sessions = sweep
		before := f.admin.PasswordHash
		rec := f.callDirect(t)
		if rec.Code != http.StatusOK {
			t.Fatalf("fail=%d: status = %d body = %s, want 200", tc.fail, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["other_sessions_revoked"] != tc.revoked {
			t.Fatalf("fail=%d: body = %s, want other_sessions_revoked %v", tc.fail, rec.Body.String(), tc.revoked)
		}
		if f.admins.users[f.admin.ID].PasswordHash == before {
			t.Fatalf("fail=%d: the password did not change", tc.fail)
		}
		if sweep.calls != 2 {
			t.Fatalf("fail=%d: sweeps = %d, want the retry", tc.fail, sweep.calls)
		}
		if got := f.sessions.sessions["other"].Revoked; got != tc.revoked {
			t.Fatalf("fail=%d: other session revoked = %v, want %v", tc.fail, got, tc.revoked)
		}
		rows := f.rows(audit.AdminPasswordChange)
		if len(rows) != 1 || rows[0].Metadata["other_sessions_revoked"] != tc.revoked {
			t.Fatalf("fail=%d: rows = %+v", tc.fail, rows)
		}
	}
}

// A login that verified the old password but created its session after the
// change's sweep is withdrawn: loginSessionStands re-reads the hash.
func TestLogin_SessionOnAPasswordChangedMeanwhileIsWithdrawn(t *testing.T) {
	admins := newFakeAdminRepo()
	a := seedAdmin(t, admins, "racer", "correct-password-123")
	sessions := newFakeSessionRepo()
	h := newTestAuth(passwordChangedDuringLogin{admins}, sessions)
	rec := httptest.NewRecorder()
	h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"racer","password":"correct-password-123"}`))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d body = %s, want 401", rec.Code, rec.Body.String())
	}
	for _, s := range sessions.sessions {
		if s.AdminID == a.ID && !s.Revoked {
			t.Fatal("a session created on the old password survived")
		}
	}
}

// passwordChangedDuringLogin answers GetByUsername with the old row and every
// later read with the hash a concurrent change wrote.
type passwordChangedDuringLogin struct{ *fakeAdminRepo }

func (p passwordChangedDuringLogin) GetByID(ctx context.Context, id string) (*model.AdminUser, error) {
	u, err := p.fakeAdminRepo.GetByID(ctx, id)
	if u != nil {
		u.PasswordHash = "$argon2id$written-by-a-concurrent-change"
	}
	return u, err
}
