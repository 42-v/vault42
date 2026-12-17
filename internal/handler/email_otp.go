package handler

import (
	"net/http"

	"github.com/42-v/vault42/internal/middleware"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/service"
)

// EmailOTPHandler handles email one-time password endpoints.
type EmailOTPHandler struct {
	authSvc       *service.AuthService
	users         repository.UserRepository
	secureCookies bool
}

// NewEmailOTPHandler creates a new email OTP handler.
func NewEmailOTPHandler(authSvc *service.AuthService, users repository.UserRepository, secureCookies bool) *EmailOTPHandler {
	return &EmailOTPHandler{authSvc: authSvc, users: users, secureCookies: secureCookies}
}

// Verify handles POST /auth/2fa/email-otp/verify.
func (h *EmailOTPHandler) Verify(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Per-account lockout gate (audit H2) — shared with TOTP/password failures.
	if h.authSvc != nil && h.authSvc.MFAVerifyLocked(r.Context(), claims.Subject) {
		WriteError(w, http.StatusTooManyRequests, "account_locked")
		return
	}
	if refuseIfSecondFactorLocked(w, r, h.authSvc, claims.Subject) {
		return
	}

	var req struct {
		// Code is the 6-digit email OTP. Required. Same shape check as
		// TOTP (exactly 6 ASCII digits); anything else is 400
		// invalid_code. A miss is 401 invalid_code and records an MFA
		// failure.
		Code string `json:"code"`
	}
	decodeErr := decodeJSON(r, &req)
	if refusedMediaType(w, decodeErr) {
		return
	}
	if decodeErr != nil || !isValidTOTPCode(req.Code) {
		WriteError(w, http.StatusBadRequest, "invalid_code")
		return
	}

	// claims.ID is the jti of the token presenting the code, and the code has
	// to be one that was mailed for that token.
	if err := h.authSvc.VerifyEmailOTP(r.Context(), claims.Subject, claims.ID, req.Code); err != nil {
		recordSecondFactorMiss(r, h.authSvc, claims)
		WriteError(w, http.StatusUnauthorized, "invalid_code")
		return
	}

	// If this is a 2FA challenge (login flow), issue real tokens
	if completeMFAIfChallenge(w, r, claims, h.authSvc, h.secureCookies, service.MFACompletion{Method: service.MethodEmailOTP}) {
		return
	}

	WriteJSON(w, http.StatusOK, VerifiedResponse{Verified: true})
}

// Resend handles POST /auth/2fa/email-otp/resend.
func (h *EmailOTPHandler) Resend(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// No code is mailed while the account's second factors are locked: it
	// could not be redeemed, and a locked account must not be a way to keep
	// mailing its owner.
	if refuseIfSecondFactorLocked(w, r, h.authSvc, claims.Subject) {
		return
	}

	user, err := h.users.GetByID(r.Context(), claims.Subject)
	if err != nil || user == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Bound to claims.ID: the code this mails is good for the token that asked
	// for it and for no other challenge.
	if err := h.authSvc.SendEmailOTP(r.Context(), claims.Subject, user.Email, claims.ID); err != nil {
		WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	WriteJSON(w, http.StatusOK, StatusResponse{Status: "sent"})
}
