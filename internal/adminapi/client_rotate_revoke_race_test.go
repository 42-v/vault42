package adminapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/tests/mocks"
)

// V42C-11. Rotation read the client, spent an Argon2 hash, and wrote the whole
// row back, active flag included, so a revoke that committed in between
// answered 200 and was then undone. The mock below behaves like the two real
// statements: Deactivate sets active=false, RotateSecret writes only the hash
// and only while the client is active.
func TestRotateClientSecret_DoesNotUndoARevokeThatLandsDuringIt(t *testing.T) {
	stored := &model.Client{
		ID: "11111111-1111-1111-1111-111111111111", Name: "svc", Role: "service",
		Active: true, Scopes: []string{"mint:token"}, SecretHash: "old-hash",
	}
	clients := &mocks.MockClientRepo{
		GetByIDFn: func(context.Context, string) (*model.Client, error) {
			snapshot := *stored
			stored.Active = false // the other super_admin's revoke commits right after this read
			return &snapshot, nil
		},
		UpdateFn: func(_ context.Context, c *model.Client) error {
			*stored = *c
			return nil
		},
		RotateSecretFn: func(_ context.Context, _ string, hash string) error {
			if !stored.Active {
				return repository.ErrClientInactive
			}
			stored.SecretHash = hash
			return nil
		},
	}
	h := newTestHandler(nil, nil, clients, nil)
	req := withPathValue(withActor(jsonReq(http.MethodPost, "/admin/clients/"+stored.ID+"/rotate", "")), map[string]string{"id": stored.ID})
	rec := httptest.NewRecorder()
	h.RotateClientSecret(rec, req)

	if stored.Active {
		t.Fatal("the revoke was undone by the rotation")
	}
	if rec.Code != http.StatusConflict {
		t.Fatalf("rotate of a client revoked mid-request = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if stored.SecretHash != "old-hash" {
		t.Fatal("a revoked client was given a new secret")
	}
}

// Control: an active client still rotates.
func TestRotateClientSecret_ActiveClientRotates(t *testing.T) {
	stored := &model.Client{ID: "22222222-2222-2222-2222-222222222222", Name: "svc", Active: true, SecretHash: "old-hash"}
	clients := &mocks.MockClientRepo{
		GetByIDFn: func(context.Context, string) (*model.Client, error) { c := *stored; return &c, nil },
		RotateSecretFn: func(_ context.Context, _ string, hash string) error {
			stored.SecretHash = hash
			return nil
		},
	}
	h := newTestHandler(nil, nil, clients, nil)
	req := withPathValue(withActor(jsonReq(http.MethodPost, "/admin/clients/"+stored.ID+"/rotate", "")), map[string]string{"id": stored.ID})
	rec := httptest.NewRecorder()
	h.RotateClientSecret(rec, req)
	if rec.Code != http.StatusOK || stored.SecretHash == "old-hash" || !stored.Active {
		t.Fatalf("rotate = %d %s, hash changed=%v active=%v", rec.Code, rec.Body.String(), stored.SecretHash != "old-hash", stored.Active)
	}
}
