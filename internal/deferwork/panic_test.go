package deferwork

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A panic in a deferred job ended the process.
//
// The worker goroutine is not a request goroutine, so net/http's recover does
// not cover it and middleware.Recovery never sees it. Every job on the pool is
// queued by a request an unauthenticated caller can make -- a verification
// mail, a reset mail, the honeypot alert -- so one nil dereference in any of
// them was the whole service, and every other deferred send with it.
//
// The first test runs the job in a child process, because before the fix there
// was no way to observe the outcome from inside the process it killed.

const panicChildEnv = "DEFERWORK_PANIC_CHILD"

func TestJobPanicDoesNotEndTheProcess(t *testing.T) {
	if os.Getenv(panicChildEnv) == "1" {
		done := make(chan struct{})
		Go(func(context.Context) {
			var m map[string]int
			// A runtime.Error, not a string: the shape real bugs have.
			m["x"] = 1 //nolint:staticcheck // SA5000 is the point: the nil-map write is the panic under test
		})
		Go(func(context.Context) { close(done) })
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			fmt.Println("CHILD: the job queued behind the panic never ran")
			os.Exit(3)
		}
		// The second job can finish on another worker before the first one
		// has unwound, so wait for the recover rather than race it.
		for deadline := time.Now().Add(5 * time.Second); Panicked() == 0 && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		fmt.Printf("CHILD: survived panicked=%d\n", Panicked())
		os.Exit(0)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestJobPanicDoesNotEndTheProcess$")
	cmd.Env = append(os.Environ(), panicChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("a panic in one deferred job ended the process: %v\n%.400s", err, out)
	}
	if !strings.Contains(string(out), "CHILD: survived panicked=1") {
		t.Fatalf("the child did not report the recovered panic:\n%.400s", out)
	}
	if !strings.Contains(string(out), "PANIC: deferwork: job panicked") {
		t.Fatalf("the panic was swallowed without a log line:\n%.400s", out)
	}
}

// The worker has to come back, not just the process: with one worker, a panic
// that took the goroutine down would leave the queue undrained and Close
// waiting on nothing.
func TestWorkerSurvivesAPanicAndDrains(t *testing.T) {
	d := New(1, 8)

	var ran atomic.Int64
	d.Enqueue(func(context.Context) { panic("boom") })
	d.Enqueue(func(context.Context) { panic(fmt.Errorf("an error value")) })
	for i := 0; i < 3; i++ {
		d.Enqueue(func(context.Context) { ran.Add(1) })
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Close(ctx); err != nil {
		t.Fatalf("Close: %v — the only worker died with the job", err)
	}
	if got := ran.Load(); got != 3 {
		t.Fatalf("ran %d of the 3 jobs queued behind the panics", got)
	}
	if got := d.Panicked(); got != 2 {
		t.Fatalf("Panicked() = %d, want 2", got)
	}
	var nilDispatcher *Dispatcher
	if nilDispatcher.Panicked() != 0 {
		t.Fatal("a nil dispatcher reports panics")
	}
}
