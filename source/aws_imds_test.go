package source

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	imdsTokenPath      = "/latest/api/token"
	imdsTokenHeader    = "X-aws-ec2-metadata-token"
	imdsTokenTTLHeader = "X-aws-ec2-metadata-token-ttl-seconds"
)

// grantIMDSToken answers a session-token request the way IMDS does: the token in the body and the granted TTL echoed in a header, which is what the SDK dates the token by.
func grantIMDSToken(w http.ResponseWriter, token string, ttlSeconds int) {
	w.Header().Set(imdsTokenTTLHeader, strconv.Itoa(ttlSeconds))
	_, _ = w.Write([]byte(token))
}

// awsWithIMDS is an EC2-runtime source whose metadata client points at srv.
func awsWithIMDS(srv *httptest.Server) *AWS {
	return NewAWS(WithAWSEnv(envFunc(nil)), WithAWSIMDS(newIMDSClient(srv.URL, srv.Client())))
}

// fakeIMDS emulates IMDSv2: a token must be minted via PUT /latest/api/token (with a TTL header) before any GET, which must carry the token header.
func fakeIMDS(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	const tokenValue = "FAKE-IMDS-TOKEN"
	tokenlessGets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == imdsTokenPath:
			if r.Header.Get(imdsTokenTTLHeader) == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			grantIMDSToken(w, tokenValue, 300)
		case r.Method == http.MethodGet:
			if r.Header.Get(imdsTokenHeader) != tokenValue {
				tokenlessGets++
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("i-0123456789abcdef"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &tokenlessGets
}

func TestIMDSGetUsesTokenFirst(t *testing.T) {
	srv, tokenlessGets := fakeIMDS(t)

	body, err := awsWithIMDS(srv).imdsGet(context.Background(), "instance-id")
	if err != nil {
		t.Fatalf("imdsGet: %v", err)
	}
	if string(body) != "i-0123456789abcdef" {
		t.Errorf("body = %q, want instance-id", body)
	}
	if *tokenlessGets != 0 {
		t.Errorf("client made %d tokenless GETs; IMDSv2 requires token-first", *tokenlessGets)
	}
}

// The SDK's default is to fall back to a token-less IMDSv1 read when the token endpoint answers 403, 404 or 405, or cannot be reached. This source must fail closed on every one of them.
func TestNoIMDSv1Fallback(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusInternalServerError} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var gets int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut {
					w.WriteHeader(status)
					return
				}
				atomic.AddInt64(&gets, 1)
				_, _ = w.Write([]byte("should-never-be-reached"))
			}))
			defer srv.Close()

			a := awsWithIMDS(srv)
			// Twice: the SDK remembers a failed token request, and the second read must not go token-less either.
			for i := 0; i < 2; i++ {
				if _, err := a.imdsGet(context.Background(), "instance-id"); err == nil {
					t.Fatal("expected error when token cannot be minted, got nil")
				}
			}
			if _, err := a.Detect(context.Background()); err == nil {
				t.Error("Detect succeeded without a session token")
			}
			if n := atomic.LoadInt64(&gets); n != 0 {
				t.Errorf("client fell back to %d tokenless GETs; must fail closed instead", n)
			}
		})
	}
}

// A token endpoint that hangs is the other trigger for the SDK's fallback.
func TestNoIMDSv1FallbackWhenTheTokenEndpointTimesOut(t *testing.T) {
	var gets int64
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			<-release
			return
		}
		atomic.AddInt64(&gets, 1)
	}))
	defer srv.Close()
	defer close(release)

	a := awsWithIMDS(srv)
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		_, err := a.imdsGet(ctx, "instance-id")
		cancel()
		if err == nil {
			t.Fatal("expected an error")
		}
	}
	if n := atomic.LoadInt64(&gets); n != 0 {
		t.Errorf("client fell back to %d tokenless GETs after a token timeout", n)
	}
}

func TestIMDSTokenTTLHeaderSent(t *testing.T) {
	var gotTTL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			gotTTL = r.Header.Get(imdsTokenTTLHeader)
			grantIMDSToken(w, "tok", 300)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	if _, err := awsWithIMDS(srv).imdsGet(context.Background(), "x"); err != nil {
		t.Fatalf("imdsGet: %v", err)
	}
	// The SDK chooses the lifetime; what matters is that one is requested.
	if n, err := strconv.Atoi(gotTTL); err != nil || n <= 0 {
		t.Errorf("TTL header = %q, want a positive number of seconds", gotTTL)
	}
}

// A session token per read meant two round trips per metadata field, and Detect alone made four — against a service that rate-limits.
func TestIMDSSessionTokenIsReused(t *testing.T) {
	var tokens, gets int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == imdsTokenPath {
			atomic.AddInt64(&tokens, 1)
			grantIMDSToken(w, "session-token", 300)
			return
		}
		atomic.AddInt64(&gets, 1)
		if r.Header.Get(imdsTokenHeader) != "session-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("value"))
	}))
	defer srv.Close()

	a := awsWithIMDS(srv)
	for i := 0; i < 5; i++ {
		if _, err := a.imdsGet(context.Background(), "instance-id"); err != nil {
			t.Fatalf("imdsGet: %v", err)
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
func TestIMDSSessionTokenMintedOnceUnderConcurrency(t *testing.T) {
	var tokens int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			atomic.AddInt64(&tokens, 1)
			time.Sleep(5 * time.Millisecond)
			grantIMDSToken(w, "session-token", 300)
			return
		}
		_, _ = w.Write([]byte("value"))
	}))
	defer srv.Close()

	a := awsWithIMDS(srv)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = a.imdsGet(context.Background(), "instance-id")
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt64(&tokens); got != 1 {
		t.Errorf("session tokens minted = %d under 20 concurrent reads, want 1", got)
	}
}

// An expired token must be renewed rather than reused into a 401.
func TestIMDSSessionTokenRenewedAfterTTL(t *testing.T) {
	var tokens int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			atomic.AddInt64(&tokens, 1)
			// A zero TTL is expired as soon as the clock moves.
			grantIMDSToken(w, "session-token", 0)
			return
		}
		_, _ = w.Write([]byte("value"))
	}))
	defer srv.Close()

	a := awsWithIMDS(srv)
	for i := 0; i < 3; i++ {
		if _, err := a.imdsGet(context.Background(), "x"); err != nil {
			t.Fatalf("imdsGet: %v", err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if got := atomic.LoadInt64(&tokens); got != 3 {
		t.Errorf("session tokens minted = %d, want 3: a token past its TTL must not be reused", got)
	}
}

// Off EC2 the probe must fail once and quickly, not retry: every detector runs before a runtime is chosen.
func TestIMDSDoesNotRetry(t *testing.T) {
	var calls int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	if _, err := awsWithIMDS(srv).imdsGet(context.Background(), "instance-id"); err == nil {
		t.Fatal("expected an error")
	}
	if n := atomic.LoadInt64(&calls); n != 1 {
		t.Errorf("made %d requests, want 1", n)
	}
}
