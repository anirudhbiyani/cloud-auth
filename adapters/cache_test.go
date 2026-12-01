package adapters

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func TestGetFetchesThenCaches(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	clk := core.NewFakeClock(base)
	var fetches int32
	fetch := func(ctx context.Context) (*core.Credentials, error) {
		atomic.AddInt32(&fetches, 1)
		return &core.Credentials{AccessToken: "tok", Expiry: base.Add(time.Hour)}, nil
	}
	c := newCredCache(fetch, WithClock(clk), WithBuffer(5*time.Minute), withJitter(0))

	for i := 0; i < 3; i++ {
		got, err := c.Get(context.Background())
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.AccessToken != "tok" {
			t.Errorf("token = %q", got.AccessToken)
		}
	}
	if n := atomic.LoadInt32(&fetches); n != 1 {
		t.Errorf("fetched %d times, want 1 (cached within TTL)", n)
	}
}

func TestGetRefreshesWithinBuffer(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	clk := core.NewFakeClock(base)
	var fetches int32
	fetch := func(ctx context.Context) (*core.Credentials, error) {
		atomic.AddInt32(&fetches, 1)
		return &core.Credentials{
			AccessToken: "tok",
			Expiry:      clk.Now().Add(time.Hour),
		}, nil
	}
	c := newCredCache(fetch, WithClock(clk), WithBuffer(5*time.Minute), withJitter(0))

	if _, err := c.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Advance to within the 5m refresh buffer of the 1h expiry.
	clk.Advance(56 * time.Minute)
	if _, err := c.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !eventually(func() bool { return atomic.LoadInt32(&fetches) == 2 }) {
		t.Errorf("fetched %d times, want 2 (background refresh inside buffer)", atomic.LoadInt32(&fetches))
	}
}

// eventually polls for a condition the background refresh satisfies asynchronously.
func eventually(cond func() bool) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

func TestGetSingleFlightOnColdCache(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	clk := core.NewFakeClock(base)
	var fetches int32
	fetch := func(ctx context.Context) (*core.Credentials, error) {
		atomic.AddInt32(&fetches, 1)
		time.Sleep(20 * time.Millisecond) // widen the race window
		return &core.Credentials{AccessToken: "tok", Expiry: base.Add(time.Hour)}, nil
	}
	c := newCredCache(fetch, WithClock(clk), WithBuffer(time.Minute), withJitter(0))

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Get(context.Background())
		}()
	}
	wg.Wait()
	if n := atomic.LoadInt32(&fetches); n != 1 {
		t.Errorf("fetched %d times under concurrency, want 1 (single-flight)", n)
	}
}

// Inside the refresh buffer the cached value is still served, but a failing upstream must be retried at the error back-off, not once per Get.
func TestFailedRefreshInsideBufferBacksOff(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	clk := core.NewFakeClock(base)
	var fetches int32
	fetch := func(context.Context) (*core.Credentials, error) {
		if atomic.AddInt32(&fetches, 1) == 1 {
			return &core.Credentials{AccessToken: "tok", Expiry: base.Add(2 * time.Minute)}, nil // already inside the buffer
		}
		return nil, errors.New("upstream down")
	}
	c := newCredCache(fetch, WithClock(clk), WithBuffer(5*time.Minute), withJitter(0))

	for i := 0; i < 200; i++ {
		if _, err := c.Get(context.Background()); err != nil {
			t.Fatalf("Get: %v", err)
		}
		time.Sleep(100 * time.Microsecond) // let a background refresh finish
	}
	// One initial fetch, one failed refresh; the clock never moves past the back-off.
	if n := atomic.LoadInt32(&fetches); n > 2 {
		t.Errorf("fetched %d times with the clock frozen inside the error back-off, want at most 2", n)
	}
}

// Regression for the audit's probe H: credentials whose expiry never parsed were cached forever — advancing a year used to yield exactly one fetch.
func TestCredentialsWithUnknownExpiryAreRefused(t *testing.T) {
	var calls int64
	clock := core.NewFakeClock(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	c := newCredCache(func(context.Context) (*core.Credentials, error) {
		atomic.AddInt64(&calls, 1)
		return &core.Credentials{Cloud: core.AWS, AccessKeyID: "ASIA123"}, nil // zero Expiry
	}, WithClock(clock), withErrorTTL(0))

	creds, err := c.Get(context.Background())
	if err == nil {
		t.Fatalf("want an error, got credentials %v", creds)
	}
	if !strings.Contains(err.Error(), "unknown expiry") {
		t.Errorf("error should name the problem, got %v", err)
	}
	if got := atomic.LoadInt64(&calls); got != 1 {
		t.Errorf("fetches = %d, want 1: the loop must not spin on an unusable result", got)
	}
}

// A fetch reporting success with no credentials at all is the same class of bug.
func TestNilCredentialsAreRefused(t *testing.T) {
	c := newCredCache(func(context.Context) (*core.Credentials, error) { return nil, nil }, withErrorTTL(0))
	if _, err := c.Get(context.Background()); err == nil {
		t.Fatal("want an error when a fetch returns neither credentials nor an error")
	}
}

func validCreds(clk core.Clock) *core.Credentials {
	return &core.Credentials{Cloud: core.AWS, AccessKeyID: "ASIA", Expiry: clk.Now().Add(time.Hour)}
}

// 100 callers on warm credentials must not trigger any refresh at all.
func TestHundredCallersBeforeExpiry(t *testing.T) {
	clk := core.NewFakeClock(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	var fetches int64
	c := newCredCache(func(context.Context) (*core.Credentials, error) {
		atomic.AddInt64(&fetches, 1)
		return validCreds(clk), nil
	}, WithClock(clk), WithBuffer(time.Minute), withJitter(0))

	if _, err := c.Get(context.Background()); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Get(context.Background()); err != nil {
				t.Errorf("Get: %v", err)
			}
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt64(&fetches); got != 1 {
		t.Errorf("fetches = %d, want 1: warm credentials must be served without refreshing", got)
	}
}

// 100 callers arriving on a cold cache must collapse into one exchange, and all must receive the same credentials.
func TestHundredCallersDuringRefresh(t *testing.T) {
	clk := core.NewFakeClock(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	var fetches int64
	release := make(chan struct{})
	c := newCredCache(func(context.Context) (*core.Credentials, error) {
		atomic.AddInt64(&fetches, 1)
		<-release // hold every caller in the window
		return validCreds(clk), nil
	}, WithClock(clk), WithBuffer(time.Minute), withJitter(0))

	var wg sync.WaitGroup
	got := make([]string, 100)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			creds, err := c.Get(context.Background())
			if err != nil {
				t.Errorf("Get: %v", err)
				return
			}
			got[i] = creds.Reveal().AccessKeyID
		}(i)
	}
	time.Sleep(50 * time.Millisecond) // let them all queue
	close(release)
	wg.Wait()

	if n := atomic.LoadInt64(&fetches); n != 1 {
		t.Errorf("fetches = %d, want 1: concurrent callers must share one exchange", n)
	}
	for i, v := range got {
		if v != "ASIA" {
			t.Errorf("caller %d got %q, want the shared result", i, v)
		}
	}
}

// The audit measured 200 STS calls for 200 callers during an outage.
func TestRefreshFailureWithConcurrentWaiters(t *testing.T) {
	clk := core.NewFakeClock(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	var fetches int64
	boom := errors.New("STS 503")
	c := newCredCache(func(context.Context) (*core.Credentials, error) {
		atomic.AddInt64(&fetches, 1)
		time.Sleep(5 * time.Millisecond)
		return nil, boom
	}, WithClock(clk), WithBuffer(time.Minute), withJitter(0), withErrorTTL(time.Minute))

	var wg sync.WaitGroup
	var errCount int64
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Get(context.Background()); errors.Is(err, boom) {
				atomic.AddInt64(&errCount, 1)
			}
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt64(&errCount); got != 200 {
		t.Errorf("%d of 200 callers saw the error; every caller must be told", got)
	}
	if got := atomic.LoadInt64(&fetches); got > 2 {
		t.Errorf("fetches = %d for 200 callers during an outage: that is a retry storm", got)
	}
}

// Recovery must not be blocked by the negative cache once its window passes.
func TestRecoveryAfterFailure(t *testing.T) {
	clk := core.NewFakeClock(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	var fail atomic.Bool
	fail.Store(true)
	c := newCredCache(func(context.Context) (*core.Credentials, error) {
		if fail.Load() {
			return nil, errors.New("down")
		}
		return validCreds(clk), nil
	}, WithClock(clk), WithBuffer(time.Minute), withJitter(0), withErrorTTL(10*time.Millisecond))

	if _, err := c.Get(context.Background()); err == nil {
		t.Fatal("want the initial failure")
	}
	fail.Store(false)
	clk.Advance(time.Second) // past the error window

	if _, err := c.Get(context.Background()); err != nil {
		t.Fatalf("must recover once the upstream does: %v", err)
	}
}

// A caller's deadline is its own.
func TestCallerCancellationDoesNotAbortTheRefresh(t *testing.T) {
	clk := core.NewFakeClock(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	release := make(chan struct{})
	var fetches int64
	c := newCredCache(func(context.Context) (*core.Credentials, error) {
		atomic.AddInt64(&fetches, 1)
		<-release
		return validCreds(clk), nil
	}, WithClock(clk), WithBuffer(time.Minute), withJitter(0))

	// A patient caller starts the refresh.
	patient := make(chan error, 1)
	go func() {
		_, err := c.Get(context.Background())
		patient <- err
	}()
	time.Sleep(20 * time.Millisecond)

	// An impatient caller must return on its own deadline, not the refresh's.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Get(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("want DeadlineExceeded, got %v", err)
	}
	if waited := time.Since(start); waited > 500*time.Millisecond {
		t.Errorf("impatient caller waited %v; its context was ignored", waited)
	}

	// The cancellation must not have aborted the shared refresh.
	close(release)
	if err := <-patient; err != nil {
		t.Errorf("the patient caller's refresh was collateral damage: %v", err)
	}
	if n := atomic.LoadInt64(&fetches); n != 1 {
		t.Errorf("fetches = %d, want 1", n)
	}
}

func TestInvalidateForcesARefresh(t *testing.T) {
	clk := core.NewFakeClock(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	var fetches int64
	c := newCredCache(func(context.Context) (*core.Credentials, error) {
		atomic.AddInt64(&fetches, 1)
		return validCreds(clk), nil
	}, WithClock(clk), WithBuffer(time.Minute), withJitter(0))

	if _, err := c.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt64(&fetches); n != 1 {
		t.Fatalf("fetches = %d, want 1 before invalidation", n)
	}

	// A caller that saw a 403 knows something the expiry cannot express.
	c.Invalidate()
	if _, err := c.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt64(&fetches); n != 2 {
		t.Errorf("fetches = %d, want 2 after Invalidate", n)
	}
}

// Jitter must stay inside its bound, or a fleet either synchronizes or refreshes far too early.
func TestJitterStaysWithinBounds(t *testing.T) {
	c := newCredCache(func(context.Context) (*core.Credentials, error) { return nil, nil },
		withJitter(30*time.Second))
	for i := 0; i < 1000; i++ {
		if d := c.drawJitter(); d < 0 || d >= 30*time.Second {
			t.Fatalf("drawJitter() = %v, outside [0, 30s)", d)
		}
	}
	zero := newCredCache(func(context.Context) (*core.Credentials, error) { return nil, nil }, withJitter(0))
	if d := zero.drawJitter(); d != 0 {
		t.Errorf("withJitter(0) must be deterministic, got %v", d)
	}
}

// A refresh that was already fetching when Invalidate was called holds what the caller just declared bad: it must not repopulate the cache, and a caller waiting on it must get the refresh that replaces it.
func TestInvalidateDisownsAnInflightRefresh(t *testing.T) {
	clk := core.NewFakeClock(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var fetches atomic.Int64
	c := newCredCache(func(context.Context) (*core.Credentials, error) {
		n := fetches.Add(1)
		started <- struct{}{}
		if n == 1 {
			<-release
			return &core.Credentials{Cloud: core.AWS, AccessKeyID: "STALE", Expiry: clk.Now().Add(time.Hour)}, nil
		}
		return &core.Credentials{Cloud: core.AWS, AccessKeyID: "FRESH", Expiry: clk.Now().Add(time.Hour)}, nil
	}, WithClock(clk), withJitter(0))

	got := make(chan *core.Credentials, 1)
	go func() {
		creds, err := c.Get(context.Background())
		if err != nil {
			t.Error(err)
		}
		got <- creds
	}()
	<-started // the first fetch is running
	c.Invalidate()
	close(release)

	if creds := <-got; creds == nil || creds.Reveal().AccessKeyID != "FRESH" {
		t.Fatalf("the waiting caller got %+v, want the post-invalidation credentials", creds)
	}
	creds, err := c.Get(context.Background())
	if err != nil || creds.Reveal().AccessKeyID != "FRESH" {
		t.Errorf("cache holds %+v (%v), want the post-invalidation credentials", creds, err)
	}
	if n := fetches.Load(); n != 2 {
		t.Errorf("fetches = %d, want 2", n)
	}
}
