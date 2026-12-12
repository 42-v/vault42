package main

import (
	"os"
	"strings"
	"testing"
)

// M-22 wiring pin: in the production profile a failed cache init must lead to
// cache.NewPending (fail-closed limiters answer 503, /readyz not_ready via
// CacheRequired), and the memory fallback must stay on the non-production
// branch only.
func TestProductionHasNoMemoryCacheFallback_M22(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	prod := strings.Index(s, "if err != nil && cfg.Profile == config.ProfileProduction {")
	pending := strings.Index(s, "cache.NewPending(")
	dev := strings.Index(s, "} else if err != nil {")
	mem := strings.Index(s, "appCache = cache.NewMemoryCache()")
	required := strings.Index(s, "CacheRequired: func() error {")
	if prod < 0 || pending < 0 || dev < 0 || mem < 0 || required < 0 {
		t.Fatalf("wiring missing: prod %d pending %d dev %d mem %d required %d", prod, pending, dev, mem, required)
	}
	if !(prod < pending && pending < dev && dev < mem) {
		t.Fatalf("the memory fallback is reachable in production (prod %d pending %d dev %d mem %d)", prod, pending, dev, mem)
	}
	if strings.Count(s, "cache.NewMemoryCache()") != 1 {
		t.Fatal("a second memory fallback appeared in main.go")
	}
}
