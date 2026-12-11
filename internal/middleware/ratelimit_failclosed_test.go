package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	"github.com/42-v/vault42/tests/mocks"
)

// L4: when the cache errors, a FailClosed limiter returns 503 (no per-pod
// in-memory fallback that would multiply the limit across replicas), while a
// default limiter degrades gracefully (still serves the request).
func TestRateLimit_FailClosedOnCacheError(t *testing.T) {
	errCache := &mocks.MockCache{
		IncrementFn: func(_ context.Context, _ string, _ time.Duration) (int64, error) {
			return 0, errors.New("cache down")
		},
	}
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

	t.Run("fail closed -> 503", func(t *testing.T) {
		h := RateLimit(errCache, RateLimitConfig{
			Limit: 5, Window: time.Minute, KeyFunc: IPRateLimitKey, FailClosed: true,
		}, true)(http.HandlerFunc(ok))
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "1.2.3.4:1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("fail-closed should be 503 on cache error, got %d", rec.Code)
		}
	})

	t.Run("default degrades gracefully -> 200", func(t *testing.T) {
		h := RateLimit(errCache, RateLimitConfig{
			Limit: 5, Window: time.Minute, KeyFunc: IPRateLimitKey,
		}, true)(http.HandlerFunc(ok))
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "1.2.3.4:1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("default limiter should fall back and serve, got %d", rec.Code)
		}
	})
}

// M-22: the cache a production pod gets when the shared cache was unreachable
// at boot is a cache.Pending, not a memory fallback, so the login limiter
// answers 503 on every request rather than counting per process (5x401, then
// 429, never 503 — the reviewer's run). Once reached, it counts normally.
func TestRateLimit_FailClosedWhileTheCacheWasNeverReached_M22(t *testing.T) {
	ready := make(chan struct{})
	reachable := make(chan struct{})
	p := cache.NewPending(func() (cache.Cache, error) {
		select {
		case <-reachable:
			return cache.NewMemoryCache(), nil
		default:
			return nil, errors.New("connection refused")
		}
	}, time.Millisecond, func() { close(ready) })
	defer p.Close()

	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }
	h := RateLimit(p, RateLimitConfig{
		Name: "login", Limit: 5, Window: time.Minute, KeyFunc: IPRateLimitKey, FailClosed: true,
	}, true)(http.HandlerFunc(ok))
	hit := func() int {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "1.2.3.4:1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 7; i++ {
		if code := hit(); code != http.StatusServiceUnavailable {
			t.Fatalf("attempt %d: %d, want 503 while the cache was never reached", i+1, code)
		}
	}
	close(reachable)
	<-ready
	for i := 0; i < 5; i++ {
		if code := hit(); code != http.StatusUnauthorized {
			t.Fatalf("connected attempt %d: %d, want the handler's 401", i+1, code)
		}
	}
	if code := hit(); code != http.StatusTooManyRequests {
		t.Fatalf("6th connected attempt: %d, want 429", code)
	}
}
