package imds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeIMDS emulates IMDSv2: a token must be minted via PUT /latest/api/token (with a TTL header) before any GET, which must carry the token header.
func fakeIMDS(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	const tokenValue = "FAKE-IMDS-TOKEN"
	tokenlessGets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
			if r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Write([]byte(tokenValue))
		case r.Method == http.MethodGet:
			if r.Header.Get("X-aws-ec2-metadata-token") != tokenValue {
				tokenlessGets++
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Write([]byte("i-0123456789abcdef"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &tokenlessGets
}

func TestGetUsesTokenFirst(t *testing.T) {
	srv, tokenlessGets := fakeIMDS(t)
	c := New(WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))

	body, err := c.Get(context.Background(), "/latest/meta-data/instance-id")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(body) != "i-0123456789abcdef" {
		t.Errorf("body = %q, want instance-id", body)
	}
	if *tokenlessGets != 0 {
		t.Errorf("client made %d tokenless GETs; IMDSv2 requires token-first", *tokenlessGets)
	}
}

func TestNoIMDSv1Fallback(t *testing.T) {
	// Server that refuses to mint tokens (simulates a broken/blocked token endpoint).
	getCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		getCalled = true
		w.Write([]byte("should-never-be-reached"))
	}))
	defer srv.Close()

	c := New(WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))
	if _, err := c.Get(context.Background(), "/latest/meta-data/instance-id"); err == nil {
		t.Fatal("expected error when token cannot be minted, got nil")
	}
	if getCalled {
		t.Error("client fell back to a tokenless GET; must fail closed instead")
	}
}

func TestTokenTTLHeaderSent(t *testing.T) {
	var gotTTL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			gotTTL = r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds")
			w.Write([]byte("tok"))
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c := New(WithBaseURL(srv.URL), WithHTTPClient(srv.Client()), WithTokenTTL(90*time.Second))
	if _, err := c.Get(context.Background(), "/x"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if gotTTL != "90" {
		t.Errorf("TTL header = %q, want 90", gotTTL)
	}
}

// A session token per read meant two round trips per metadata field, and Detect alone made four — against a service that rate-limits.
func TestSessionTokenIsReused(t *testing.T) {
	var tokens, gets int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == tokenPath {
			atomic.AddInt64(&tokens, 1)
			_, _ = w.Write([]byte("session-token"))
			return
		}
		atomic.AddInt64(&gets, 1)
		if r.Header.Get(tokenHeader) != "session-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("value"))
	}))
	defer srv.Close()

	c := New(WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))
	for i := 0; i < 5; i++ {
		if _, err := c.Get(context.Background(), "/latest/meta-data/instance-id"); err != nil {
			t.Fatalf("Get: %v", err)
		}
	}

	if got := atomic.LoadInt64(&gets); got != 5 {
		t.Errorf("metadata reads = %d, want 5", got)
	}
	if got := atomic.LoadInt64(&tokens); got != 1 {
		t.Errorf("session tokens minted = %d, want 1 for 5 reads", got)
	}
}

// Concurrent readers share one token rather than each minting their own.
func TestSessionTokenMintedOnceUnderConcurrency(t *testing.T) {
	var tokens int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			atomic.AddInt64(&tokens, 1)
			time.Sleep(5 * time.Millisecond)
			_, _ = w.Write([]byte("session-token"))
			return
		}
		_, _ = w.Write([]byte("value"))
	}))
	defer srv.Close()

	c := New(WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.Get(context.Background(), "/latest/meta-data/instance-id")
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt64(&tokens); got != 1 {
		t.Errorf("session tokens minted = %d under 20 concurrent reads, want 1", got)
	}
}

// An expired token must be renewed rather than reused into a 401.
func TestSessionTokenRenewedAfterTTL(t *testing.T) {
	var tokens int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			atomic.AddInt64(&tokens, 1)
			_, _ = w.Write([]byte("session-token"))
			return
		}
		_, _ = w.Write([]byte("value"))
	}))
	defer srv.Close()

	// A TTL below the 5s early-renewal margin forces a mint on every read.
	c := New(WithBaseURL(srv.URL), WithHTTPClient(srv.Client()), WithTokenTTL(time.Second))
	for i := 0; i < 3; i++ {
		if _, err := c.Get(context.Background(), "/x"); err != nil {
			t.Fatalf("Get: %v", err)
		}
	}
	if got := atomic.LoadInt64(&tokens); got != 3 {
		t.Errorf("session tokens minted = %d, want 3: a token past its TTL must not be reused", got)
	}
}
