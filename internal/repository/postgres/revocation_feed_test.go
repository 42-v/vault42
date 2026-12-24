package postgres

import (
	"context"
	"testing"
	"time"
)

// An unreadable feed has to be an error: an empty page reads as "nobody is
// revoked" to every relying party that polls it.
func TestRevocationFeedRepo_SurfacesDatabaseFailures(t *testing.T) {
	page, err := NewRevocationFeedRepo(deadPool(t)).ListRevoked(context.Background(), time.Minute, "", 10)
	if err == nil || page != nil {
		t.Fatalf("a dead pool answered page %v, err %v", page, err)
	}
}
