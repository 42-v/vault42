package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// The password change's own failure arms: a counter that cannot be written, an
// Argon2 pool that is full at either hash, a refund or an audit row that fails.

func (f *pwChangeFixture) callDirect(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	admin := *f.admins.users[f.admin.ID]
	r := jsonReq(http.MethodPost, "/admin/admins/me/password", pwBody(pwChangeOld, pwChangeNew, currentCode(t)))
	r = r.WithContext(WithAdmin(WithSession(r.Context(), f.sessions.sessions["own"]), &admin))
	rec := httptest.NewRecorder()
	f.auth.ChangePassword(rec, r)
	return rec
}

func TestChangePassword_AnUnwritableCounterRefusesWithoutChecking(t *testing.T) {
	f := newPWChangeFixture(t)
	f.admins.errIncr = errors.New("db down")
	rec := f.callDirect(t)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "server_busy") {
		t.Fatalf("status = %d body = %s, want 503 server_busy", rec.Code, rec.Body.String())
	}
	if f.admins.users[f.admin.ID].PasswordHash != f.admin.PasswordHash {
		t.Fatal("the password changed without the attempt being counted")
	}
}

func TestChangePassword_AFullArgon2PoolAtTheCheckRefundsTheAttempt(t *testing.T) {
	f := newPWChangeFixture(t)
	adminapiSaturateArgon2(t)
	rec := f.callDirect(t)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d body = %s, want 503", rec.Code, rec.Body.String())
	}
	if n := f.admins.failed[f.admin.ID]; n != 0 {
		t.Fatalf("an unchecked attempt stayed charged: failed = %d", n)
	}
}

// refundSaturates fails the refund that precedes the new hash, and fills the
// Argon2 pool as it does, so the hash of the new password finds it full.
type refundSaturates struct {
	*fakeAdminRepo
	t *testing.T
}

func (r refundSaturates) RefundLoginAttempt(context.Context, string) error {
	adminapiSaturateArgon2(r.t)
	return errors.New("db down")
}

func TestChangePassword_AFullArgon2PoolAtTheNewHashChangesNothing(t *testing.T) {
	f := newPWChangeFixture(t)
	f.auth.admins = refundSaturates{f.admins, t}
	rec := f.callDirect(t)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "server_busy") {
		t.Fatalf("status = %d body = %s, want 503 server_busy", rec.Code, rec.Body.String())
	}
	if f.admins.users[f.admin.ID].PasswordHash != f.admin.PasswordHash {
		t.Fatal("the password changed although its new hash was never computed")
	}
}

// The change has committed when its audit row is written; a failed row is
// logged and the change stands.
func TestChangePassword_AFailedAuditRowDoesNotUndoTheChange(t *testing.T) {
	f := newPWChangeFixture(t)
	f.auth.auditLog = audit.NewLogger(&mocks.MockAuditRepo{InsertFn: func(context.Context, *model.AuditEntry) error {
		return errors.New("audit store down")
	}}, 0)
	before := f.admin.PasswordHash
	rec := f.callDirect(t)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s, want 200", rec.Code, rec.Body.String())
	}
	if f.admins.users[f.admin.ID].PasswordHash == before {
		t.Fatal("the password did not change")
	}
}

func TestSpendCurrentTOTP_NoEnrolledAuthenticatorAcceptsNothing(t *testing.T) {
	f := newPWChangeFixture(t)
	for _, admin := range []*model.AdminUser{
		{ID: f.admin.ID, TOTPVerified: false, TOTPSecretEnc: f.admin.TOTPSecretEnc},
		{ID: f.admin.ID, TOTPVerified: true},
	} {
		ok, err := f.auth.spendCurrentTOTP(context.Background(), admin, currentCode(t))
		if ok || err != nil {
			t.Fatalf("verified=%v has secret=%v: (%v, %v), want (false, nil)", admin.TOTPVerified, admin.TOTPSecretEnc != "", ok, err)
		}
	}
}

// auditClamp cuts at a rune boundary: a multi-byte rune straddling the limit
// is dropped whole rather than split into invalid UTF-8.
func TestAuditClamp_CutsOnARuneBoundary(t *testing.T) {
	s := strings.Repeat("a", auditFieldMax-1) + "é" + "tail"
	got := auditClamp(s)
	if !utf8.ValidString(got) {
		t.Fatalf("clamped value is not valid UTF-8: %q", got[len(got)-20:])
	}
	if want := strings.Repeat("a", auditFieldMax-1) + "...(truncated)"; got != want {
		t.Fatalf("got %q..., want the rune dropped whole", got[auditFieldMax-5:])
	}
}
