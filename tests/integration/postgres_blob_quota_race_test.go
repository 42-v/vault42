package integration_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/42-v/vault42/internal/repository/postgres"
	"github.com/42-v/vault42/internal/service"
)

var (
	blobRaceMasterKey = bytes.Repeat([]byte{7}, 32)
	blobRaceHMACKey   = bytes.Repeat([]byte{9}, 32)
)

func blobRacePod(pool *pgxpool.Pool, cfg service.BlobConfig) *service.BlobService {
	return service.NewBlobService(postgres.NewBlobRepo(&postgres.DB{Pool: pool}), blobRaceMasterKey, blobRaceHMACKey, cfg)
}

// Two pods are two services, and each one's in-process stripes order only its own
// goroutines. Only a lock in the database can stop their uploads each reading the total
// from before the other's landed, deciding it fits, and both landing.
func TestBlobQuotaHoldsAcrossPods(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	applyRealGrants(t, adminPool)
	appPool := appRolePool(t, adminPool)
	ctx := context.Background()

	// One round is a race that can be won by luck, so run enough for it not to be.
	const rounds, podsPerRound, limit = 40, 4, 1
	cfg := service.BlobConfig{MaxBlobSize: 1 << 20, QuotaBytes: 1 << 30, MaxBlobsPerUser: limit}
	pods := make([]*service.BlobService, podsPerRound)
	for i := range pods {
		pods[i] = blobRacePod(appPool, cfg)
	}

	for round := range rounds {
		owner := fmt.Sprintf("race-owner-%d", round)
		start := make(chan struct{})
		results := make(chan error, podsPerRound)
		var wg sync.WaitGroup
		for _, pod := range pods {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := pod.Upload(ctx, owner, []byte("payload"), "")
				results <- err
			}()
		}
		close(start)
		wg.Wait()
		close(results)

		for err := range results {
			if err != nil && !errors.Is(err, service.ErrQuotaExceeded) {
				t.Errorf("round %d: an upload failed for a reason other than the quota: %v", round, err)
			}
		}
	}

	var worst int
	if err := adminPool.QueryRow(ctx, `
		SELECT COALESCE(max(held), 0) FROM (
			SELECT count(*) AS held FROM objects.blobs GROUP BY pseudonym_id
		) per_owner`).Scan(&worst); err != nil {
		t.Fatalf("count blobs: %v", err)
	}
	if worst != limit {
		t.Errorf("an owner holds %d blobs against a limit of %d", worst, limit)
	}
}

// Inside the lock a replacement is one transaction, so a failed insert takes the delete
// back with it. The compensating insert written for the old shape must not run: the
// transaction is aborted by then, so it could only fail and log that a blob which is
// perfectly safe has been destroyed.
func TestBlobReplacementThatFailsLeavesTheOriginal(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	applyRealGrants(t, adminPool)
	ctx := context.Background()

	cfg := service.BlobConfig{MaxBlobSize: 1 << 20, QuotaBytes: 1 << 30, MaxBlobsPerUser: 10}
	pod := blobRacePod(appRolePool(t, adminPool), cfg)

	original := []byte("the backup worth keeping")
	if _, err := pod.UploadNamed(ctx, "replace-owner", original, "backup"); err != nil {
		t.Fatalf("first upload: %v", err)
	}

	// Refuses the next insert at the database, after the quota has said yes.
	if _, err := adminPool.Exec(ctx,
		`ALTER TABLE objects.blobs ADD CONSTRAINT refuse_new_rows CHECK (size_bytes < 0) NOT VALID`); err != nil {
		t.Fatalf("add constraint: %v", err)
	}

	var logged bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(previous)

	if _, err := pod.UploadNamed(ctx, "replace-owner", []byte("the replacement"), "backup"); err == nil {
		t.Fatal("the replacement was reported as stored")
	}
	if strings.Contains(logged.String(), "FAILED to restore") {
		t.Errorf("reported a safe blob as destroyed: %s", logged.String())
	}

	got, _, _, err := pod.DownloadNamed(ctx, "replace-owner", "backup")
	if err != nil {
		t.Fatalf("the original is gone: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("the original now reads %q", got)
	}
}
