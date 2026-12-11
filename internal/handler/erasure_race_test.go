package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// A write that lost the race with an erasure answers as middleware.LiveAccount would have
// if the request had arrived a moment later: the account is gone, and there is nothing to
// tell its former holder apart from anyone else presenting a token for it.
func TestIdentityWriteLosingTheRaceWithErasureAnswers401(t *testing.T) {
	deleted := 0
	repo := &mocks.MockIdentityRepo{
		UpsertCASFn: func(context.Context, *model.IdentityProfile, time.Time) (bool, error) { return true, nil },
		DeleteFn: func(context.Context, string) error {
			deleted++
			return nil
		},
	}
	h := newTestIdentityHandler(repo)
	h.svc.SetLiveCheck(func(context.Context, string) (bool, error) { return false, nil })

	for _, tt := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
		body any
	}{
		{"PUT /user/identity", h.Put, map[string]string{"given_name": "Jane"}},
		{"POST /user/marketing/unsubscribe", h.Unsubscribe, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			deleted = 0
			req := httptest.NewRequest(http.MethodPost, "/", jsonBody(t, tt.body))
			req = setAuthContext(req, "user-1")
			rec := httptest.NewRecorder()

			tt.call(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401; body: %s", rec.Code, rec.Body.String())
			}
			if deleted != 1 {
				t.Errorf("the row was deleted %d times, want once", deleted)
			}
		})
	}
}
