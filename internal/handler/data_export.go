package handler

import (
	"context"
	"net/http"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/middleware"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/service"
)

// maxExportAuditEvents bounds the number of audit events included in a data
// export. The right of access covers the data held, but an unbounded query
// would risk large responses and memory pressure; the most recent events are
// the relevant ones for a subject access request. Hitting the cap is reported in
// the response so the export is never silently partial.
const maxExportAuditEvents = 1000

// DataExportHandler serves the GDPR data-portability endpoint. It aggregates
// every category of personal data the service holds for the requesting user by
// reusing the existing repositories and services — it adds no storage of its
// own.
type DataExportHandler struct {
	users       repository.UserRepository
	devices     repository.DeviceRepository
	social      repository.SocialAccountRepository
	auditEvents repository.AuditRepository
	identitySvc *service.IdentityService
	blobSvc     *service.BlobService
	svcDocSvc   *service.DocumentService
	auditLog    *audit.Logger
	countries   repository.LoginCountryRepository
}

// SetLoginCountries adds the countries an account has signed in from to the export.
// It is left unset where that table is not kept at all.
func (h *DataExportHandler) SetLoginCountries(countries repository.LoginCountryRepository) {
	h.countries = countries
}

// NewDataExportHandler creates a new data export handler. blobSvc may be nil
// when blob storage is disabled; identitySvc may be nil when the identity store
// is disabled; svcDocSvc may be nil when the service document store is disabled.
// The handler degrades gracefully in every case.
func NewDataExportHandler(
	users repository.UserRepository,
	devices repository.DeviceRepository,
	social repository.SocialAccountRepository,
	auditEvents repository.AuditRepository,
	identitySvc *service.IdentityService,
	blobSvc *service.BlobService,
	svcDocSvc *service.DocumentService,
	auditLog *audit.Logger,
) *DataExportHandler {
	return &DataExportHandler{
		users:       users,
		devices:     devices,
		social:      social,
		auditEvents: auditEvents,
		identitySvc: identitySvc,
		blobSvc:     blobSvc,
		svcDocSvc:   svcDocSvc,
		auditLog:    auditLog,
	}
}

// Export handles GET /user/data-export. It returns, as JSON, all personal data
// held for the authenticated user: account metadata, the decrypted identity
// profile, devices, blob metadata (names and sizes, never contents), linked
// social accounts, and user-scoped audit events. This satisfies the data
// subject's right of access (GDPR Article 15) and right to data portability
// (GDPR Article 20).
func (h *DataExportHandler) Export(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	userID := claims.Subject

	user, err := h.users.GetByID(r.Context(), userID)
	if err != nil || user == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	resp := DataExportResponse{
		GeneratedAt: time.Now().UTC(),
		Account: DataExportAccount{
			ID:            user.ID,
			Email:         user.Email,
			EmailVerified: user.EmailVerified,
			DisplayName:   user.DisplayName,
			AvatarURL:     user.AvatarURL,
			Locale:        user.Locale,
			Roles:         user.Roles,
			MFARequired:   user.MFARequired,
			Disabled:      user.Disabled,
			Banned:        user.Banned,
			CreatedAt:     user.CreatedAt,
			UpdatedAt:     user.UpdatedAt,
			LastLoginAt:   user.LastLoginAt,
		},
		Devices:          []DataExportDevice{},
		Blobs:            []DataExportBlob{},
		SocialAccounts:   []DataExportSocialAccount{},
		LoginCountries:   []DataExportLoginCountry{},
		AuditEvents:      []DataExportAuditEvent{},
		ServiceDocuments: []*service.DocumentExport{},
	}

	identity, idErr := h.exportIdentity(r.Context(), userID)
	if idErr != nil {
		WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	resp.Identity = identity

	// Countries signed in from. A failed read fails the export rather than returning an
	// empty list, which would claim nothing is held.
	if h.countries != nil {
		countries, ccErr := h.countries.ListByUser(r.Context(), userID)
		if ccErr != nil {
			WriteError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		for _, c := range countries {
			resp.LoginCountries = append(resp.LoginCountries, DataExportLoginCountry{
				CountryCode: c.CountryCode,
				FirstSeenAt: c.FirstSeenAt,
			})
		}
	}

	// Devices.
	devices, err := h.devices.ListByUser(r.Context(), userID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	for _, d := range devices {
		resp.Devices = append(resp.Devices, DataExportDevice{
			ID:           d.ID,
			FriendlyName: d.FriendlyName,
			Trusted:      d.Trusted,
			IP:           d.IP,
			UserAgent:    d.UserAgent,
			FirstSeenAt:  d.FirstSeenAt,
			LastSeenAt:   d.LastSeenAt,
		})
	}

	// Blob metadata (names and sizes only, never contents).
	if h.blobSvc != nil {
		metas, _, blobErr := h.blobSvc.List(r.Context(), userID)
		if blobErr != nil {
			WriteError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		for _, m := range metas {
			resp.Blobs = append(resp.Blobs, DataExportBlob{
				ID:        m.ID,
				Label:     m.Label,
				Named:     m.Named,
				SizeBytes: m.SizeBytes,
				Checksum:  m.Checksum,
				CreatedAt: m.CreatedAt,
			})
		}
	}

	// Service documents, decrypted. A deliberate divergence from the blob section
	// above, which exports metadata only: blobs are opaque files the user uploaded
	// and already holds, whereas these are bounded structured records another
	// service wrote ABOUT the user, which the user has no other way to see.
	// Documents under the global sentinel are excluded by the subject-keyed lookup.
	if h.svcDocSvc != nil {
		docs, docErr := h.svcDocSvc.ExportForSubject(r.Context(), userID)
		if docErr != nil {
			WriteError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		resp.ServiceDocuments = append(resp.ServiceDocuments, docs...)
	}

	// Linked social accounts (provider tokens are deliberately excluded).
	if h.social != nil {
		accounts, socErr := h.social.ListByUser(r.Context(), userID)
		if socErr != nil {
			WriteError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		for _, a := range accounts {
			resp.SocialAccounts = append(resp.SocialAccounts, DataExportSocialAccount{
				Provider:       a.Provider,
				ProviderUserID: a.ProviderUserID,
				Email:          a.Email,
				CreatedAt:      a.CreatedAt,
			})
		}
	}

	// User-scoped audit events. The list is capped, so the total held is reported
	// alongside it: an export that is silently partial reads as complete, and the
	// subject never learns there is more to ask for.
	if h.auditEvents != nil {
		total, countErr := h.auditEvents.CountByUser(r.Context(), userID)
		if countErr != nil {
			WriteError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		entries, auditErr := h.auditEvents.Query(r.Context(), repository.AuditFilter{
			UserID: userID,
			Limit:  maxExportAuditEvents,
		})
		if auditErr != nil {
			WriteError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		resp.AuditEventsTotal = total
		resp.AuditEventsLimit = maxExportAuditEvents
		resp.AuditEventsTruncated = total > len(entries)
		for _, e := range entries {
			resp.AuditEvents = append(resp.AuditEvents, DataExportAuditEvent{
				Timestamp: e.Timestamp,
				EventType: e.EventType,
				IP:        e.IP,
				UserAgent: e.UserAgent,
				Metadata:  e.Metadata,
			})
		}
	}

	if h.auditLog != nil {
		h.auditLog.Log(r.Context(), audit.DataExport, userID, "", middleware.ClientIP(r), // #nosec G104 -- audit is best-effort, never blocks the response
			r.Header.Get("User-Agent"), "", "", nil)
	}

	WriteJSON(w, http.StatusOK, resp)
}

// exportIdentity returns the decrypted identity profile for the export, or nil
// when the identity store is disabled or holds no profile for the user: an
// absent profile is not an error. A failed read is, and the caller refuses the
// whole export rather than return one that omits a profile the store may hold.
func (h *DataExportHandler) exportIdentity(ctx context.Context, userID string) (*IdentityResponse, error) {
	if h.identitySvc == nil {
		return nil, nil
	}
	data, updatedAt, err := h.identitySvc.Get(ctx, userID)
	if err != nil || data == nil {
		return nil, err
	}
	return &IdentityResponse{
		GivenName:       data.GivenName,
		FamilyName:      data.FamilyName,
		Username:        data.Username,
		Country:         data.Country,
		State:           data.State,
		DateOfBirth:     data.DateOfBirth,
		Sex:             data.Sex,
		MarketingEmails: data.MarketingEmails,
		UpdatedAt:       updatedAt.Format(time.RFC3339),
		Billing:         data.Billing,
		Dynamic:         data.Dynamic,

		MarketingConsent: marketingConsentView(data.MarketingConsent),
	}, nil
}
