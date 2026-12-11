package handler

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// POST /mint and POST /kms/unwrap answered whether or not the audit row landed.
//
// Both discarded the error from Log under a comment saying audit must never
// block the path. For these two that is the wrong way round. A minted token is
// indistinguishable from any other and the row is the only attribution of who
// asked; an unwrap releases key material and the row is the only record that it
// did. A caller who could make the store refuse the row -- a User-Agent with a
// byte PostgreSQL will not store was enough -- got the token or the key with
// nothing behind it.
//
// Both logger modes are covered because the buffered one answered nil for an
// entry it had only queued, which is a second way to release without a row.

func refusingAuditLogger(flushEvery time.Duration) (*audit.Logger, *int) {
	attempts := new(int)
	refuse := errors.New("audit store refused the row")
	repo := &mocks.MockAuditRepo{
		InsertFn: func(context.Context, *model.AuditEntry) error { *attempts++; return refuse },
		InsertBatchFn: func(context.Context, []*model.AuditEntry) error {
			return refuse
		},
	}
	return audit.NewLogger(repo, flushEvery), attempts
}

func TestMintHandler_WithholdsTheTokenWhenTheAuditRowDoesNotLand(t *testing.T) {
	for name, flush := range map[string]time.Duration{"immediate": 0, "buffered": time.Hour} {
		t.Run(name, func(t *testing.T) {
			logger, attempts := refusingAuditLogger(flush)
			t.Cleanup(func() { _ = logger.Close(context.Background()) })
			h := newMintTestHandlerWith(t, mintHandlerSigner(t), logger)

			req := withServiceClaims(mintRequest(t, MintRequestBody{Subject: "user-1"}), mintHandlerClient, []string{MintScope})
			req.Header.Set("User-Agent", "Mozilla/5.0 \xff\xfe")
			rec := httptest.NewRecorder()
			h.Mint(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503: a token was answered for with no audit row. body=%s",
					rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "audit_unavailable") {
				t.Errorf("body = %s, want audit_unavailable", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "access_token") {
				t.Fatal("the response carries a token")
			}
			if *attempts == 0 {
				t.Error("the row was never offered to the store synchronously")
			}
		})
	}
}

// A refusal releases nothing, so its audit stays best-effort: the status the
// caller gets is the refusal, not the audit failure.
func TestMintHandler_ARefusalIsStillARefusalWhenTheAuditRowDoesNotLand(t *testing.T) {
	logger, _ := refusingAuditLogger(0)
	h := newMintTestHandlerWith(t, mintHandlerSigner(t), logger)

	rec := httptest.NewRecorder()
	h.Mint(rec, withServiceClaims(mintRequest(t, MintRequestBody{Subject: "bad subject"}), mintHandlerClient, []string{MintScope}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestKMSUnwrap_WithholdsTheKeyWhenTheAuditRowDoesNotLand(t *testing.T) {
	for name, flush := range map[string]time.Duration{"immediate": 0, "buffered": time.Hour} {
		t.Run(name, func(t *testing.T) {
			svc := newTestKMS(t, 0x11)
			logger, attempts := refusingAuditLogger(flush)
			t.Cleanup(func() { _ = logger.Close(context.Background()) })
			h := NewKMSHandler(svc, logger)

			root := []byte("this-is-a-32-byte-life42-datroot")
			env, err := svc.Wrap("life42-root-kek", root)
			if err != nil {
				t.Fatalf("wrap: %v", err)
			}
			req := withKMSClaims(kmsPost(t, "life42-root-kek", base64.StdEncoding.EncodeToString(env)), []string{"kms:unwrap"})
			rec := httptest.NewRecorder()
			h.Unwrap(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503: key material was released with no audit row", rec.Code)
			}
			if strings.Contains(rec.Body.String(), "plaintext") ||
				strings.Contains(rec.Body.String(), base64.StdEncoding.EncodeToString(root)) {
				t.Fatalf("the response carries the key: %s", rec.Body.String())
			}
			if *attempts == 0 {
				t.Error("the row was never offered to the store synchronously")
			}

			// A failed unwrap keeps its uniform 400 whatever the audit store says:
			// the oracle-resistance invariant must not gain a third answer.
			bad := withKMSClaims(kmsPost(t, "life42-root-kek", "AAAA"), []string{"kms:unwrap"})
			rec = httptest.NewRecorder()
			h.Unwrap(rec, bad)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("failed unwrap status = %d, want the uniform 400", rec.Code)
			}
		})
	}
}
