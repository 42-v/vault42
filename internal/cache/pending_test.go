package cache

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// M-22: a production pod that boots without its shared cache must not run on a
// per-process stand-in. Pending fails every call until the backend is reached,
// then delegates to it.
func TestM22PendingCacheFailsUntilTheBackendIsReached(t *testing.T) {
	ctx := context.Background()
	var reachable atomic.Bool
	backend := NewMemoryCache()
	connected := make(chan struct{})
	p := NewPending(func() (Cache, error) {
		if !reachable.Load() {
			return nil, errors.New("dial tcp: connection refused")
		}
		return backend, nil
	}, 5*time.Millisecond, func() { close(connected) })
	defer p.Close()

	time.Sleep(30 * time.Millisecond)
	if p.Connected() {
		t.Fatal("Connected before the backend was reachable")
	}
	if _, err := p.Increment(ctx, "rl:login:x", time.Minute); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Increment = %v, want ErrUnavailable (a per-process count is exactly what M-22 is)", err)
	}
	if err := p.Set(ctx, "k", "v", time.Minute); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Set = %v", err)
	}
	if _, err := p.Get(ctx, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Get = %v", err)
	}
	if _, err := p.GetAndDelete(ctx, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("GetAndDelete = %v", err)
	}
	if _, err := p.SetIfNotExists(ctx, "k", "v", time.Minute); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("SetIfNotExists = %v", err)
	}
	if _, err := p.Exists(ctx, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Exists = %v", err)
	}
	if err := p.Delete(ctx, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Delete = %v", err)
	}

	reachable.Store(true)
	select {
	case <-connected:
	case <-time.After(2 * time.Second):
		t.Fatal("never connected once the backend was reachable")
	}
	if !p.Connected() {
		t.Fatal("Connected false after onConnect")
	}
	if n, err := p.Increment(ctx, "rl:login:x", time.Minute); err != nil || n != 1 {
		t.Fatalf("Increment after connect = %d, %v", n, err)
	}
	if v, _ := backend.Get(ctx, "rl:login:x"); v != "1" {
		t.Fatalf("the backend did not receive the write: %q", v)
	}

	// Every other call reaches the backend too.
	if ok, err := p.SetIfNotExists(ctx, "k", "v", time.Minute); err != nil || !ok {
		t.Fatalf("SetIfNotExists after connect = %v, %v", ok, err)
	}
	if ok, err := p.Exists(ctx, "k"); err != nil || !ok {
		t.Fatalf("Exists after connect = %v, %v", ok, err)
	}
	if v, err := p.GetAndDelete(ctx, "k"); err != nil || v != "v" {
		t.Fatalf("GetAndDelete after connect = %q, %v", v, err)
	}
	if err := backend.Set(ctx, "d", "x", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(ctx, "d"); err != nil {
		t.Fatalf("Delete after connect = %v", err)
	}
	if ok, _ := backend.Exists(ctx, "d"); ok {
		t.Fatal("Delete did not reach the backend")
	}
}

// closeCounting is a Cache that counts its Close calls.
type closeCounting struct {
	Cache
	closed atomic.Int32
}

func (c *closeCounting) Close() error {
	c.closed.Add(1)
	return c.Cache.Close()
}

// A dial that succeeds after Close began is not installed: the connection is
// closed, onConnect does not run and the cache stays unconnected.
func TestPendingCacheDropsAConnectionThatArrivesAfterClose(t *testing.T) {
	dialing := make(chan struct{})
	release := make(chan struct{})
	backend := &closeCounting{Cache: NewMemoryCache()}
	var connected atomic.Bool
	p := NewPending(func() (Cache, error) {
		close(dialing)
		<-release
		return backend, nil
	}, time.Millisecond, func() { connected.Store(true) })

	<-dialing
	closed := make(chan error, 1)
	go func() { closed <- p.Close() }()
	<-p.stop
	close(release)

	if err := <-closed; err != nil {
		t.Fatalf("Close = %v", err)
	}
	if p.Connected() || connected.Load() {
		t.Fatal("a connection that arrived after Close was installed")
	}
	if n := backend.closed.Load(); n != 1 {
		t.Fatalf("the late connection was closed %d time(s), want 1", n)
	}
}

func TestM22PendingCacheCloseStopsDialling(t *testing.T) {
	var dials atomic.Int32
	p := NewPending(func() (Cache, error) { dials.Add(1); return nil, errors.New("down") }, time.Millisecond, nil)
	time.Sleep(10 * time.Millisecond)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	n := dials.Load()
	time.Sleep(10 * time.Millisecond)
	if dials.Load() != n {
		t.Fatal("still dialing after Close")
	}
}
