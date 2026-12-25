package adminapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/rbac"
)

// V42C-9. A TOTP setup request from a second password-only session that was
// already past SessionAuth when the owner's enrolment committed used to write
// a new secret and totp_verified=false over the enrolled row, which opened
// password-only login again for whoever held that session. The write is now
// conditional on the account still being unenrolled.
func TestTOTPSetup_InFlightSetupCannotUndoAnEnrolment(t *testing.T) {
	const pw = "the-real-admin-password-0002"
	repo := newFakeAdminRepo()
	row := seedAdmin(t, repo, "root", pw)
	row.Role = string(rbac.RoleSuperAdmin)
	sessions := newFakeSessionRepo()
	h := NewAuthHandler(repo, sessions, testAuditLog(), make([]byte, 32), "", time.Hour, 5, 30*time.Minute)
	guard := SessionAuth(sessions, repo, nil, nil)

	body := func(rec *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %q: %v", rec.Body.String(), err)
		}
		return out
	}
	login := func() string {
		rec := httptest.NewRecorder()
		h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"`+pw+`"}`))
		if rec.Code != http.StatusOK {
			t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
		}
		return body(rec)["token"].(string)
	}
	call := func(token, path, reqBody string, fn http.HandlerFunc) *httptest.ResponseRecorder {
		req := jsonReq(http.MethodPost, path, reqBody)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		guard(fn).ServeHTTP(rec, req)
		return rec
	}

	ownerTok := login()
	intruderTok := login()

	rec := call(ownerTok, "/admin/admins/me/totp/setup", "", h.TOTPSetup)
	ownerSecret := body(rec)["secret"].(string)
	ownerSecretEnc := repo.users[row.ID].TOTPSecretEnc

	// What SessionAuth handed the intruder's setup handler before the commit.
	intruderSession, _ := sessions.GetByTokenHash(context.Background(), hashSessionToken(intruderTok))
	staleRow, _ := repo.GetByID(context.Background(), row.ID)
	stale := *staleRow

	code, _ := vaultcrypto.GenerateTOTPCode(ownerSecret, time.Now())
	if rec := call(ownerTok, "/admin/admins/me/totp/verify", `{"code":"`+code+`"}`, h.TOTPVerify); rec.Code != http.StatusOK {
		t.Fatalf("owner verify = %d %s", rec.Code, rec.Body.String())
	}

	// The in-flight handler runs on the stale row.
	req := jsonReq(http.MethodPost, "/admin/admins/me/totp/setup", "")
	req = req.WithContext(WithAdmin(WithSession(req.Context(), intruderSession), &stale))
	rec = httptest.NewRecorder()
	h.TOTPSetup(rec, req)

	if rec.Code != http.StatusConflict {
		t.Errorf("in-flight setup after the owner enrolled = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if got := repo.users[row.ID]; !got.TOTPVerified || got.TOTPSecretEnc != ownerSecretEnc {
		t.Fatalf("the owner's enrolment was undone: totp_verified=%v, secret replaced=%v",
			got.TOTPVerified, got.TOTPSecretEnc != ownerSecretEnc)
	}
	// Password alone must not open a session that reaches anything.
	rec = httptest.NewRecorder()
	h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"`+pw+`"}`))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("password-only login after enrolment = %d, want 401", rec.Code)
	}
}

// ownerEnrolsFirst is a request body that lets the owner's enrolment commit
// while the request it belongs to is already past SessionAuth. A caller can
// hold that window open by sending the headers and keeping the body back.
type ownerEnrolsFirst struct {
	enroll func()
	body   io.Reader
}

func (b *ownerEnrolsFirst) Read(p []byte) (int, error) {
	if b.enroll != nil {
		b.enroll()
		b.enroll = nil
	}
	return b.body.Read(p)
}

// The other half of V42C-9: the verify step wrote the whole row back from the
// copy SessionAuth had read, so an intruder's verify that was in flight when the
// owner enrolled put the intruder's secret over the owner's.
func TestTOTPVerify_InFlightVerifyCannotReplaceAnEnrolment(t *testing.T) {
	const pw = "the-real-admin-password-0003"
	repo := newFakeAdminRepo()
	row := seedAdmin(t, repo, "root", pw)
	row.Role = string(rbac.RoleSuperAdmin)
	sessions := newFakeSessionRepo()
	h := NewAuthHandler(repo, sessions, testAuditLog(), make([]byte, 32), "", time.Hour, 5, 30*time.Minute)
	guard := SessionAuth(sessions, repo, nil, nil)

	field := func(rec *httptest.ResponseRecorder, key string) string {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("status %d body %q: %v", rec.Code, rec.Body.String(), err)
		}
		return out[key].(string)
	}
	login := func() string {
		rec := httptest.NewRecorder()
		h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"`+pw+`"}`))
		return field(rec, "token")
	}
	call := func(token, path string, body io.Reader, fn http.HandlerFunc) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		guard(fn).ServeHTTP(rec, req)
		return rec
	}
	codeBody := func(secret string, at time.Time) io.Reader {
		code, err := vaultcrypto.GenerateTOTPCode(secret, at)
		if err != nil {
			t.Fatal(err)
		}
		return strings.NewReader(`{"code":"` + code + `"}`)
	}

	ownerTok, intruderTok := login(), login()
	intruderSecret := field(call(intruderTok, "/admin/admins/me/totp/setup", nil, h.TOTPSetup), "secret")

	var ownerSecretEnc string
	// The next time step, which the one-step window accepts and the owner's
	// code has not used up.
	now := time.Now()
	rec := call(intruderTok, "/admin/admins/me/totp/verify", &ownerEnrolsFirst{
		enroll: func() {
			ownerSecret := field(call(ownerTok, "/admin/admins/me/totp/setup", nil, h.TOTPSetup), "secret")
			ownerSecretEnc = repo.users[row.ID].TOTPSecretEnc
			if rec := call(ownerTok, "/admin/admins/me/totp/verify", codeBody(ownerSecret, now), h.TOTPVerify); rec.Code != http.StatusOK {
				t.Fatalf("owner verify = %d %s", rec.Code, rec.Body.String())
			}
		},
		body: codeBody(intruderSecret, now.Add(30*time.Second)),
	}, h.TOTPVerify)

	if rec.Code != http.StatusConflict {
		t.Errorf("in-flight verify after the owner enrolled = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if got := repo.users[row.ID]; !got.TOTPVerified || got.TOTPSecretEnc != ownerSecretEnc {
		t.Fatalf("the intruder's authenticator replaced the owner's: totp_verified=%v, secret replaced=%v",
			got.TOTPVerified, got.TOTPSecretEnc != ownerSecretEnc)
	}
	session, _ := sessions.GetByTokenHash(context.Background(), hashSessionToken(ownerTok))
	if session == nil || session.Revoked {
		t.Error("the refused verify ended the owner's session")
	}
}
