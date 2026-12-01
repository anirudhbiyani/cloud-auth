package adapters

import (
	"context"
	"errors"
	"math/rand"
	"sync"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

const (
	// defaultBuffer is how long before expiry a refresh is started.
	defaultBuffer = 5 * time.Minute
	// defaultJitter spreads a fleet's refreshes.
	defaultJitter = 30 * time.Second
	// defaultErrorTTL is how long a failure is remembered.
	defaultErrorTTL = 2 * time.Second
	// defaultFetchTimeout bounds a background refresh.
	defaultFetchTimeout = 30 * time.Second
)

// credCache is the in-memory credential cache behind every adapter: it memoizes credentials and refreshes them before they expire.
type credCache struct {
	fetch    func(ctx context.Context) (*core.Credentials, error) // obtains fresh credentials
	buffer   time.Duration
	jitter   time.Duration
	errorTTL time.Duration
	clock    core.Clock

	mu       sync.Mutex
	cached   *core.Credentials
	inflight chan struct{} // non-nil while a refresh is running
	// gen counts invalidations: a refresh that started before one must not store what it fetched.
	gen      uint64
	lastErr  error
	errUntil time.Time
	// skew is the jitter drawn for the current credentials.
	skew time.Duration
}

type Option func(*credCache)

// WithClock sets the clock used for cache expiry (defaults to system clock).
func WithClock(c core.Clock) Option { return func(x *credCache) { x.clock = c } }

// WithBuffer sets the pre-expiry refresh buffer.
func WithBuffer(d time.Duration) Option { return func(x *credCache) { x.buffer = d } }

// withJitter sets how much the refresh buffer varies between refreshes.
func withJitter(d time.Duration) Option { return func(x *credCache) { x.jitter = d } }

// withErrorTTL sets how long a fetch failure is remembered before another attempt is made.
func withErrorTTL(d time.Duration) Option { return func(x *credCache) { x.errorTTL = d } }

func newCredCache(fetch func(context.Context) (*core.Credentials, error), opts ...Option) *credCache {
	c := &credCache{
		fetch:    fetch,
		buffer:   defaultBuffer,
		jitter:   defaultJitter,
		errorTTL: defaultErrorTTL,
		clock:    core.SystemClock{},
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Get returns cached credentials, refreshing them if absent or expired, and starting a background refresh if they are within the refresh buffer.
func (c *credCache) Get(ctx context.Context) (*core.Credentials, error) {
	c.mu.Lock()
	now := c.clock.Now()

	// Still genuinely valid: return it.
	if creds := c.serveLocked(now); creds != nil {
		// Inside the buffer a refresh is started per call, so it must honour the error back-off too: otherwise a failing upstream is hit once per Get.
		backingOff := c.lastErr != nil && now.Before(c.errUntil)
		if c.cached.Expired(now, c.buffer+c.skew) && c.inflight == nil && !backingOff {
			c.startRefreshLocked()
		}
		c.mu.Unlock()
		return creds, nil
	}

	// Expired or absent, and a recent attempt failed: return that failure rather than piling onto a service that is already down.
	if c.lastErr != nil && now.Before(c.errUntil) {
		err := c.lastErr
		c.mu.Unlock()
		return nil, err
	}

	wait := c.inflight
	if wait == nil {
		wait = c.startRefreshLocked()
	}
	c.mu.Unlock()

	select {
	case <-ctx.Done():
		// This caller's deadline is its own.
		return nil, ctx.Err()
	case <-wait:
	}

	// Take whatever that refresh produced.
	c.mu.Lock()
	if creds := c.serveLocked(c.clock.Now()); creds != nil {
		c.mu.Unlock()
		return creds, nil
	}
	err := c.lastErr
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	// The refresh stored nothing: it was invalidated while running. Wait on the one that replaces it.
	return c.Get(ctx)
}

// serveLocked returns a copy of the cached credentials if they are usable, or nil.
func (c *credCache) serveLocked(now time.Time) *core.Credentials {
	if c.cached == nil || c.cached.Expired(now, 0) {
		return nil
	}
	cp := *c.cached
	return &cp
}

func (c *credCache) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cached = nil
	c.lastErr = nil
	c.errUntil = time.Time{}
	// A refresh already running fetched, or is fetching, what is being discarded: disown it, so the next Get starts a new one.
	c.gen++
	c.inflight = nil
}

// startRefreshLocked begins one refresh and returns the channel that closes when it finishes.
func (c *credCache) startRefreshLocked() chan struct{} {
	done := make(chan struct{})
	c.inflight = done
	gen := c.gen

	go func() {
		// Detached from any caller's context: a caller that cancels must not abort a refresh the other waiters depend on.
		ctx, cancel := context.WithTimeout(context.Background(), defaultFetchTimeout)
		defer cancel()

		fresh, err := c.fetch(ctx)

		c.mu.Lock()
		now := c.clock.Now()
		switch {
		case c.gen != gen:
			// Invalidated while fetching: the result predates the invalidation, and a newer refresh owns the cache.
		case err != nil:
			c.storeErrLocked(err, now)
		// A fetch that succeeds but hands back credentials which are already expired — a nil result, or the zero Expiry that Credentials.Expired treats as unusable — must be an error, not a value.
		case fresh == nil:
			c.storeErrLocked(errNoCredentials, now)
		case fresh.Expired(now, 0):
			c.storeErrLocked(&staleFetchError{expiry: fresh.Expiry}, now)
		default:
			c.cached, c.lastErr, c.errUntil = fresh, nil, time.Time{}
			c.skew = c.drawJitter()
		}
		if c.inflight == done {
			c.inflight = nil
		}
		c.mu.Unlock()

		close(done)
	}()

	return done
}

// drawJitter returns a random offset in [0, jitter) added to the refresh buffer, so instances that started together do not refresh together.
func (c *credCache) drawJitter() time.Duration {
	if c.jitter <= 0 {
		return 0
	}
	return time.Duration(rand.Int63n(int64(c.jitter))) // #nosec G404 -- spreading load, not a secret
}

// storeErrLocked records a failure for the negative-cache window.
func (c *credCache) storeErrLocked(err error, now time.Time) {
	c.lastErr = err
	c.errUntil = now.Add(c.errorTTL)
}

// errNoCredentials is returned when a fetch reports success but produces nothing.
var errNoCredentials = errors.New("cloud-auth/cache: fetch returned no credentials and no error")

// staleFetchError reports a fetch that produced credentials already past their usable window.
type staleFetchError struct{ expiry time.Time }

func (e *staleFetchError) Error() string {
	if e.expiry.IsZero() {
		return "cloud-auth/cache: fetch returned credentials with an unknown expiry, which cannot " +
			"be cached; the exchanger should have rejected the STS response that produced them"
	}
	return "cloud-auth/cache: fetch returned credentials that expired at " +
		e.expiry.UTC().Format(time.RFC3339) + "; check this host's clock against the STS endpoint"
}
