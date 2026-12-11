package main

import (
	"os"
	"strings"
	"testing"
)

// M-24: the HMAC binding of reset:, verify: and confirm: values only protects
// anything if the one cache every consumer shares is the bound one. The
// wrapper's own behaviour is tested in internal/cache; this pins the wiring:
// main wraps appCache right after creating it (including the memory fallback)
// and before anything is handed the cache.
func TestMainBindsTheSharedCache_M24(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	wrap := strings.Index(s, "appCache = cache.NewBound(appCache, hmacSecret)")
	if wrap < 0 {
		t.Fatal("main.go no longer wraps appCache with cache.NewBound(appCache, hmacSecret)")
	}
	created := strings.Index(s, "appCache, err := cache.NewCache(")
	fallback := strings.Index(s, "appCache = cache.NewMemoryCache()")
	firstUse := strings.Index(s, "service.NewAuthService(")
	if created < 0 || fallback < 0 || firstUse < 0 || !(created < wrap && fallback < wrap && wrap < firstUse) {
		t.Fatalf("the wrap must follow the cache creation and its fallback and precede every consumer "+
			"(created %d, fallback %d, wrap %d, first consumer %d)", created, fallback, wrap, firstUse)
	}
}
