package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/service"
	"github.com/42-v/vault42/tests/mocks"
)

func newTestDataExportHandler(
	users *mocks.MockUserRepo,
	devices *mocks.MockDeviceRepo,
	social *mocks.MockSocialAccountRepo,
	auditEvents *mocks.MockAuditRepo,
	identity *mocks.MockIdentityRepo,
	blobs *mocks.MockBlobRepo,
) *DataExportHandler {
	idSvc := service.NewIdentityService(identity, identityMasterKey(), identityHMACSecret())
	blobSvc := service.NewBlobService(blobs, identityMasterKey(), identityHMACSecret(), service.BlobConfig{
		MaxBlobSize:     1024 * 1024,
		MaxBlobsPerUser: 10,
		QuotaBytes:      10 * 1024 * 1024,
	})
	return NewDataExportHandler(users, devices, social, auditEvents, idSvc, blobSvc, nil, newTestAuditLogger())
}

func TestDataExport_Aggregate(t *testing.T) {
	const userID = "user-123"
	now := time.Now()

	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{
				ID:            id,
				Email:         "subject@example.com",
				EmailVerified: true,
				DisplayName:   "Data Subject",
				Locale:        "sk",
				Roles:         []string{"user"},
				CreatedAt:     now,
				UpdatedAt:     now,
			}, nil
		},
	}

	idData := &service.IdentityData{GivenName: "Jane", FamilyName: "Doe", Country: "SK"}
	plaintext, _ := json.Marshal(idData)
	identity := &mocks.MockIdentityRepo{
		GetByPseudonymFn: func(_ context.Context, _ string) (*model.IdentityProfile, error) {
			return &model.IdentityProfile{DataEnc: encryptTestData(t, plaintext, userID), UpdatedAt: now}, nil
		},
	}

	devices := &mocks.MockDeviceRepo{
		ListByUserFn: func(_ context.Context, _ string) ([]*model.Device, error) {
			return []*model.Device{{ID: "device-1", UserID: userID, FriendlyName: "Laptop", FirstSeenAt: now}}, nil
		},
	}

	blobs := &mocks.MockBlobRepo{
		ListByPseudonymFn: func(_ context.Context, _ string) ([]*model.Blob, error) {
			return []*model.Blob{{ID: "blob-1", SizeBytes: 42, Checksum: "sha256:abc", CreatedAt: now}}, nil
		},
	}

	social := &mocks.MockSocialAccountRepo{
		ListByUserFn: func(_ context.Context, _ string) ([]*model.SocialAccount, error) {
			return []*model.SocialAccount{{Provider: "github", ProviderUserID: "gh-99", Email: "subject@example.com", CreatedAt: now}}, nil
		},
	}

	var gotFilter repository.AuditFilter
	auditEvents := &mocks.MockAuditRepo{
		QueryFn: func(_ context.Context, f repository.AuditFilter) ([]*model.AuditEntry, error) {
			gotFilter = f
			return []*model.AuditEntry{{EventType: "login_success", UserID: userID, IP: "203.0.113.7", Timestamp: now}}, nil
		},
	}

	h := newTestDataExportHandler(users, devices, social, auditEvents, identity, blobs)

	req := httptest.NewRequest(http.MethodGet, "/user/data-export", nil)
	req = setAuthContext(req, userID)
	rec := httptest.NewRecorder()

	h.Export(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d; body: %s", rec.Code, rec.Body.String())
	}

	var resp DataExportResponse
	decodeResponse(t, rec, &resp)

	if resp.Account.Email != "subject@example.com" {
		t.Fatalf("account email = %q", resp.Account.Email)
	}
	if resp.Identity == nil || resp.Identity.GivenName != "Jane" || resp.Identity.Country != "SK" {
		t.Fatalf("identity not exported correctly: %+v", resp.Identity)
	}
	if len(resp.Devices) != 1 || resp.Devices[0].FriendlyName != "Laptop" {
		t.Fatalf("devices not exported: %+v", resp.Devices)
	}
	if len(resp.Blobs) != 1 || resp.Blobs[0].SizeBytes != 42 {
		t.Fatalf("blob metadata not exported: %+v", resp.Blobs)
	}
	if len(resp.SocialAccounts) != 1 || resp.SocialAccounts[0].Provider != "github" {
		t.Fatalf("social accounts not exported: %+v", resp.SocialAccounts)
	}
	if len(resp.AuditEvents) != 1 || resp.AuditEvents[0].EventType != "login_success" {
		t.Fatalf("audit events not exported: %+v", resp.AuditEvents)
	}
	if gotFilter.UserID != userID {
		t.Fatalf("audit query was not scoped to the user: %+v", gotFilter)
	}

	// Blob contents must never appear in the export.
	if bytes.Contains(rec.Body.Bytes(), []byte("data_enc")) {
		t.Fatal("export response leaked blob ciphertext field")
	}
}

// An export capped at maxExportAuditEvents that says nothing about the cap is
// indistinguishable from a complete one: the subject reads 1000 events, concludes
// that is everything the service holds, and never asks for the rest. Art. 15 is
// only satisfied if the response admits what it left out.
func TestDataExport_DeclaresAuditTruncation(t *testing.T) {
	const userID = "user-123"

	newExport := func(t *testing.T, held int) DataExportResponse {
		t.Helper()

		returned := held
		if returned > maxExportAuditEvents {
			returned = maxExportAuditEvents
		}
		entries := make([]*model.AuditEntry, returned)
		for i := range entries {
			entries[i] = &model.AuditEntry{EventType: "login_success", UserID: userID}
		}

		users := &mocks.MockUserRepo{
			GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
				return &model.User{ID: id, Email: "subject@example.com"}, nil
			},
		}
		auditEvents := &mocks.MockAuditRepo{
			CountByUserFn: func(_ context.Context, _ string) (int, error) { return held, nil },
			QueryFn: func(_ context.Context, _ repository.AuditFilter) ([]*model.AuditEntry, error) {
				return entries, nil
			},
		}

		h := newTestDataExportHandler(users, &mocks.MockDeviceRepo{}, &mocks.MockSocialAccountRepo{},
			auditEvents, &mocks.MockIdentityRepo{}, &mocks.MockBlobRepo{})

		req := setAuthContext(httptest.NewRequest(http.MethodGet, "/user/data-export", nil), userID)
		rec := httptest.NewRecorder()
		h.Export(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d; body: %s", rec.Code, rec.Body.String())
		}
		var resp DataExportResponse
		decodeResponse(t, rec, &resp)
		return resp
	}

	t.Run("complete export is not flagged", func(t *testing.T) {
		resp := newExport(t, 3)
		if resp.AuditEventsTruncated {
			t.Error("a complete export was flagged as truncated, which would send the subject chasing data that is already in front of them")
		}
		if resp.AuditEventsTotal != 3 || len(resp.AuditEvents) != 3 {
			t.Errorf("total = %d, returned = %d, want 3 and 3", resp.AuditEventsTotal, len(resp.AuditEvents))
		}
		if resp.AuditEventsLimit != maxExportAuditEvents {
			t.Errorf("limit = %d, want %d", resp.AuditEventsLimit, maxExportAuditEvents)
		}
	})

	t.Run("partial export declares the total held", func(t *testing.T) {
		resp := newExport(t, maxExportAuditEvents+7)
		if !resp.AuditEventsTruncated {
			t.Fatal("an export missing 7 events reported itself as complete")
		}
		if resp.AuditEventsTotal != maxExportAuditEvents+7 {
			t.Errorf("total = %d, want %d: without it the subject cannot tell how much is missing",
				resp.AuditEventsTotal, maxExportAuditEvents+7)
		}
		if len(resp.AuditEvents) != maxExportAuditEvents {
			t.Errorf("returned %d events, want the cap of %d", len(resp.AuditEvents), maxExportAuditEvents)
		}
	})
}

// A failed count must not degrade to zero: total=0 alongside a full page of
// events would read as a complete export of nothing.
func TestDataExport_AuditCountFailure(t *testing.T) {
	const userID = "user-123"

	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "subject@example.com"}, nil
		},
	}
	auditEvents := &mocks.MockAuditRepo{
		CountByUserFn: func(_ context.Context, _ string) (int, error) {
			return 0, errors.New("audit unavailable")
		},
	}

	h := newTestDataExportHandler(users, &mocks.MockDeviceRepo{}, &mocks.MockSocialAccountRepo{},
		auditEvents, &mocks.MockIdentityRepo{}, &mocks.MockBlobRepo{})

	req := setAuthContext(httptest.NewRequest(http.MethodGet, "/user/data-export", nil), userID)
	rec := httptest.NewRecorder()
	h.Export(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d; body: %s", rec.Code, rec.Body.String())
	}
}

func TestDataExport_Unauthenticated(t *testing.T) {
	h := newTestDataExportHandler(
		&mocks.MockUserRepo{}, &mocks.MockDeviceRepo{}, &mocks.MockSocialAccountRepo{},
		&mocks.MockAuditRepo{}, &mocks.MockIdentityRepo{}, &mocks.MockBlobRepo{},
	)

	req := httptest.NewRequest(http.MethodGet, "/user/data-export", nil)
	// No auth context set.
	rec := httptest.NewRecorder()

	h.Export(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d; body: %s", rec.Code, rec.Body.String())
	}
}

// The access right covers everything held, and this document is what docs/PRIVACY.md
// says answers it. GET /user/identity has returned the consent record for a while, and
// the export built the same struct and left it out, while login_countries has a row per
// country and appeared nowhere a data subject could see it.
func TestDataExport_IncludesConsentProvenanceAndLoginCountries(t *testing.T) {
	const userID = "user-123"
	seen := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	users := &mocks.MockUserRepo{GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
		return &model.User{ID: id, Email: "a@example.com"}, nil
	}}
	var stored *model.IdentityProfile
	identityRepo := &mocks.MockIdentityRepo{
		UpsertFn: func(_ context.Context, p *model.IdentityProfile) error { stored = p; return nil },
		GetByPseudonymFn: func(context.Context, string) (*model.IdentityProfile, error) {
			return stored, nil
		},
	}
	idSvc := service.NewIdentityService(identityRepo, make([]byte, 32), []byte("test-hmac-secret"))
	data := &service.IdentityData{}
	data.StampMarketingConsent(true, service.ConsentSourceProfile, "")
	if err := idSvc.Upsert(context.Background(), userID, data); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	h := NewDataExportHandler(users, &mocks.MockDeviceRepo{}, &mocks.MockSocialAccountRepo{}, &mocks.MockAuditRepo{},
		idSvc, nil, nil, newTestAuditLogger())
	h.SetLoginCountries(&mocks.MockLoginCountryRepo{
		ListByUserFn: func(_ context.Context, id string) ([]*model.LoginCountry, error) {
			if id != userID {
				t.Errorf("listed countries for %q", id)
			}
			return []*model.LoginCountry{{CountryCode: "SK", FirstSeenAt: seen}}, nil
		},
	})

	req := setAuthContext(httptest.NewRequest(http.MethodGet, "/user/data-export", nil), userID)
	rec := httptest.NewRecorder()
	h.Export(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body.String())
	}
	var got struct {
		Identity struct {
			MarketingConsent *struct {
				Granted     bool   `json:"granted"`
				Source      string `json:"source"`
				Affirmative bool   `json:"affirmative"`
			} `json:"marketing_consent"`
		} `json:"identity"`
		LoginCountries []struct {
			CountryCode string    `json:"country_code"`
			FirstSeenAt time.Time `json:"first_seen_at"`
		} `json:"login_countries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if c := got.Identity.MarketingConsent; c == nil || !c.Granted || c.Source != service.ConsentSourceProfile || !c.Affirmative {
		t.Errorf("marketing_consent = %+v, want the provenance GET /user/identity returns", c)
	}
	if len(got.LoginCountries) != 1 || got.LoginCountries[0].CountryCode != "SK" || !got.LoginCountries[0].FirstSeenAt.Equal(seen) {
		t.Errorf("login_countries = %+v, want SK first seen %s", got.LoginCountries, seen)
	}
}

func TestDataExport_NeverOmitsLoginCountriesSilently(t *testing.T) {
	users := &mocks.MockUserRepo{GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
		return &model.User{ID: id, Email: "a@example.com"}, nil
	}}
	h := NewDataExportHandler(users, &mocks.MockDeviceRepo{}, &mocks.MockSocialAccountRepo{}, &mocks.MockAuditRepo{},
		nil, nil, nil, newTestAuditLogger())
	h.SetLoginCountries(&mocks.MockLoginCountryRepo{
		ListByUserFn: func(context.Context, string) ([]*model.LoginCountry, error) {
			return nil, errors.New("db down")
		},
	})
	req := setAuthContext(httptest.NewRequest(http.MethodGet, "/user/data-export", nil), "user-123")
	rec := httptest.NewRecorder()
	h.Export(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500: a partial export claiming to be whole is what Art. 15 forbids", rec.Code)
	}
}
