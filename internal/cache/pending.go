package cache

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrUnavailable is returned by a Pending cache until its backend has been
// reached for the first time.
var ErrUnavailable = errors.New("cache: backend not reachable yet")

// Pending stands in for a shared cache that could not be reached at startup
// (M-22). Where the memory fallback would quietly turn every cross-replica
// control into a per-pod one (limiters admitting N times their budget, OTP and
// TOTP replay guards per pod) while /readyz said ready, Pending answers every
// call with ErrUnavailable: the fail-closed limiters answer 503, and Connected
// reports false so the readiness probe can keep the pod out of rotation. A
// background loop keeps dialing; the first success is used from then on, and
// a later outage of a backend that was once reached is that backend's own
// error handling, unchanged.
type Pending struct {
	mu    sync.RWMutex
	inner Cache
	stop  chan struct{}
	once  sync.Once
	done  chan struct{}
}

// NewPending starts dialing in the background, every interval, until dial
// succeeds or Close is called. onConnect, if non-nil, runs once on success.
func NewPending(dial func() (Cache, error), interval time.Duration, onConnect func()) *Pending {
	p := &Pending{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(p.done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-t.C:
			}
			c, err := dial()
			if err != nil {
				continue
			}
			p.mu.Lock()
			select {
			case <-p.stop:
				p.mu.Unlock()
				_ = c.Close()
				return
			default:
			}
			p.inner = c
			p.mu.Unlock()
			if onConnect != nil {
				onConnect()
			}
			return
		}
	}()
	return p
}

// Connected reports whether the backend has been reached.
func (p *Pending) Connected() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.inner != nil
}

func (p *Pending) get() Cache {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.inner
}

// Get is Cache.Get on the backend, or ErrUnavailable before it is reached.
func (p *Pending) Get(ctx context.Context, key string) (string, error) {
	if c := p.get(); c != nil {
		return c.Get(ctx, key)
	}
	return "", ErrUnavailable
}

// Set is Cache.Set on the backend, or ErrUnavailable before it is reached.
func (p *Pending) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if c := p.get(); c != nil {
		return c.Set(ctx, key, value, ttl)
	}
	return ErrUnavailable
}

// Delete is Cache.Delete on the backend, or ErrUnavailable before it is reached.
func (p *Pending) Delete(ctx context.Context, key string) error {
	if c := p.get(); c != nil {
		return c.Delete(ctx, key)
	}
	return ErrUnavailable
}

// GetAndDelete is Cache.GetAndDelete on the backend, or ErrUnavailable before it is reached.
func (p *Pending) GetAndDelete(ctx context.Context, key string) (string, error) {
	if c := p.get(); c != nil {
		return c.GetAndDelete(ctx, key)
	}
	return "", ErrUnavailable
}

// SetIfNotExists is Cache.SetIfNotExists on the backend, or ErrUnavailable before it is reached.
func (p *Pending) SetIfNotExists(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	if c := p.get(); c != nil {
		return c.SetIfNotExists(ctx, key, value, ttl)
	}
	return false, ErrUnavailable
}

// Increment is Cache.Increment on the backend, or ErrUnavailable before it is reached.
func (p *Pending) Increment(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	if c := p.get(); c != nil {
		return c.Increment(ctx, key, ttl)
	}
	return 0, ErrUnavailable
}

// Exists is Cache.Exists on the backend, or ErrUnavailable before it is reached.
func (p *Pending) Exists(ctx context.Context, key string) (bool, error) {
	if c := p.get(); c != nil {
		return c.Exists(ctx, key)
	}
	return false, ErrUnavailable
}

// Close stops the dial loop and closes the backend if one was reached.
func (p *Pending) Close() error {
	p.once.Do(func() { close(p.stop) })
	<-p.done
	if c := p.get(); c != nil {
		return c.Close()
	}
	return nil
}
