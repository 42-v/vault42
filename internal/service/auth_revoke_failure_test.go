package service

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/metrics"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/tests/mocks"
)

// Every refused rotation revokes the family it refused, and every one of those
// revocations discarded its error (`// #nosec G104 -- best-effort`). The caller
// is refused either way, which is right; what the discarded error hid is that
// the family stayed live, so a stolen sibling token kept rotating, and nothing
// in the log, the metrics or the audit trail said so.

// lockedBuffer is a log sink the audit flusher and the test can share.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureServiceLog(t *testing.T) *lockedBuffer {
	t.Helper()
	b := &lockedBuffer{}
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return b
}

// familyOriginRepo adds the family-origin read the absolute session lifetime
// needs, which the shared mock does not implement.
type familyOriginRepo struct {
	*mocks.MockRefreshTokenRepo
	origin time.Time
}

func (r familyOriginRepo) FamilyOrigin(context.Context, string) (time.Time, error) {
	return r.origin, nil
}

type revokeFailureArm struct {
	name string
	// setup shapes the presented token and the service so Refresh reaches the
	// revocation under test.
	setup func(o *mockAuthOpts, fp string)
	after func(svc *AuthService, o *mockAuthOpts)
}

func revokeFailureArms() []revokeFailureArm {
	liveUser := func(o *mockAuthOpts) {
		o.userRepo.GetByIDFn = func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com"}, nil
		}
	}
	token := func(o *mockAuthOpts, mutate func(*model.RefreshToken)) {
		o.tokenRepo.GetByTokenHashFn = func(context.Context, string) (*model.RefreshToken, error) {
			rt := &model.RefreshToken{
				ID: "rt-1", UserID: "user-1", ClientID: "client-1", FamilyID: "fam-1",
				ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(),
			}
			mutate(rt)
			return rt, nil
		}
	}
	return []revokeFailureArm{
		{
			name: "replay",
			setup: func(o *mockAuthOpts, fp string) {
				token(o, func(rt *model.RefreshToken) { rt.Used = true; rt.FingerprintHash = fp })
			},
		},
		{
			name: "fingerprint anomaly",
			setup: func(o *mockAuthOpts, _ string) {
				other := vaultcrypto.ComputeFingerprint(vaultcrypto.FingerprintInput{IP: "9.9.9.9", UserAgent: "Other"})
				token(o, func(rt *model.RefreshToken) { rt.FingerprintHash = other })
			},
		},
		{
			name: "account no longer holds sessions",
			setup: func(o *mockAuthOpts, fp string) {
				token(o, func(rt *model.RefreshToken) { rt.FingerprintHash = fp })
				o.tokenRepo.MarkUsedFn = func(context.Context, string) (bool, error) { return true, nil }
				o.userRepo.GetByIDFn = func(_ context.Context, id string) (*model.User, error) {
					return &model.User{ID: id, Email: "user@example.com", Banned: true}, nil
				}
			},
		},
		{
			name: "family revoked during rotation",
			setup: func(o *mockAuthOpts, fp string) {
				token(o, func(rt *model.RefreshToken) { rt.FingerprintHash = fp })
				o.tokenRepo.MarkUsedFn = func(context.Context, string) (bool, error) { return true, nil }
				liveUser(o)
				o.tokenRepo.CreateFn = func(context.Context, *model.RefreshToken) error {
					return repository.ErrFamilyRevoked
				}
			},
		},
		{
			name: "session lifetime exceeded",
			setup: func(o *mockAuthOpts, fp string) {
				token(o, func(rt *model.RefreshToken) { rt.FingerprintHash = fp })
			},
			after: func(svc *AuthService, o *mockAuthOpts) {
				svc.tokenSvc.SetMaxSessionLifetime(time.Hour)
				svc.tokens = familyOriginRepo{MockRefreshTokenRepo: o.tokenRepo, origin: time.Now().Add(-2 * time.Hour)}
			},
		},
		{
			name: "session inactivity exceeded",
			setup: func(o *mockAuthOpts, fp string) {
				token(o, func(rt *model.RefreshToken) {
					rt.FingerprintHash = fp
					rt.CreatedAt = time.Now().Add(-2 * time.Hour)
				})
			},
			after: func(svc *AuthService, _ *mockAuthOpts) {
				svc.tokenSvc.SetInactivityTimeout(time.Hour)
			},
		},
	}
}

func TestRefreshRefusal_AFailedFamilyRevocationIsLoggedAndCounted(t *testing.T) {
	fp := vaultcrypto.ComputeFingerprint(vaultcrypto.FingerprintInput{IP: "1.2.3.4", UserAgent: "TestAgent"})

	for _, arm := range revokeFailureArms() {
		t.Run(arm.name, func(t *testing.T) {
			revokeCalls := 0
			var opts *mockAuthOpts
			svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
				opts = o
				arm.setup(o, fp)
				o.tokenRepo.RevokeFamilyFn = func(context.Context, string) error {
					revokeCalls++
					return errors.New("revoke family: connection reset")
				}
			})
			if arm.after != nil {
				arm.after(svc, opts)
			}
			zero := func() int64 { return 0 }
			collector := metrics.NewCollector(zero, zero, func() int { return 0 })
			svc.SetMetrics(collector)
			logs := captureServiceLog(t)

			if _, err := svc.Refresh(context.Background(), "presented-refresh-cookie", "1.2.3.4", "TestAgent",
				vaultcrypto.FingerprintInput{}); err == nil {
				t.Fatal("the refused rotation was accepted")
			}
			if revokeCalls == 0 {
				t.Fatal("the arm never reached a family revocation; the setup is wrong, not the code")
			}

			line := logs.String()
			if !strings.Contains(line, "fam-1") || !strings.Contains(line, "not revoked") {
				t.Errorf("no log line names the family that stayed live; log was:\n%s", line)
			}
			if strings.Contains(line, "presented-refresh-cookie") {
				t.Error("the log line carries the presented refresh token")
			}

			rec := httptest.NewRecorder()
			collector.Handler()(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			if !strings.Contains(rec.Body.String(), "vault_refresh_family_revoke_failures_total 1") {
				t.Error("the failed revocation did not reach vault_refresh_family_revoke_failures_total")
			}
		})
	}
}

// The rotation arm (repository.ErrFamilyRevoked between the mark-used CAS and
// the insert) already writes an audit.TokenRevoke row. It now says whether the
// revocation it records happened, with the same family_revoked key
// containRefreshReuse writes on audit.RefreshTokenReplayed.
func TestRefreshRefusal_TheRotationArmRecordsWhetherTheFamilyWasRevoked(t *testing.T) {
	fp := vaultcrypto.ComputeFingerprint(vaultcrypto.FingerprintInput{IP: "1.2.3.4", UserAgent: "TestAgent"})

	for _, tc := range []struct {
		name      string
		revokeErr error
		want      bool
	}{
		{"revocation failed", errors.New("revoke family: connection reset"), false},
		{"revocation succeeded", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captured := &capturedAudit{}
			var arm revokeFailureArm
			for _, a := range revokeFailureArms() {
				if a.name == "family revoked during rotation" {
					arm = a
				}
			}
			svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
				arm.setup(o, fp)
				o.auditRepo = captured.repo()
				o.tokenRepo.RevokeFamilyFn = func(context.Context, string) error { return tc.revokeErr }
			})
			captureServiceLog(t)

			if _, err := svc.Refresh(context.Background(), "presented-refresh-cookie", "1.2.3.4", "TestAgent",
				vaultcrypto.FingerprintInput{}); !errors.Is(err, ErrReplayDetected) {
				t.Fatalf("err = %v, want ErrReplayDetected (the outcome must not change)", err)
			}

			var row *model.AuditEntry
			for _, e := range captured.ofType(audit.TokenRevoke) {
				if e.Metadata["reason"] == "family_revoked_during_rotation" {
					e := e
					row = &e
				}
			}
			if row == nil {
				t.Fatal("no token_revoke row for the rotation arm")
			}
			got, ok := row.Metadata["family_revoked"].(bool)
			if !ok || got != tc.want {
				t.Errorf("family_revoked = %v (present %v), want %v", row.Metadata["family_revoked"], ok, tc.want)
			}
			if row.Metadata["family_id"] != "fam-1" {
				t.Errorf("family_id = %v, want fam-1", row.Metadata["family_id"])
			}
		})
	}
}
