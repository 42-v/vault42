package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/deferwork"
)

// drainDeferred returns once every job queued so far has finished, so a test asserting
// that something did NOT happen is not just asserting it had not happened yet. A sleep
// passes whenever the job is slower than the sleep. The queue is first in, first out and
// these occupy every worker, so by the time they are all running nothing before them is
// still queued or still in progress.
func drainDeferred(t *testing.T) {
	t.Helper()
	var running sync.WaitGroup
	running.Add(deferwork.DefaultWorkers)
	release := make(chan struct{})
	defer close(release)
	for range deferwork.DefaultWorkers {
		deferwork.Go(func(context.Context) {
			running.Done()
			<-release
		})
	}
	drained := make(chan struct{})
	go func() {
		running.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(30 * time.Second):
		t.Fatal("deferred work did not finish")
	}
}
