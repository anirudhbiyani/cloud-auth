package target

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// 429 used to be a permanent failure, so a brief rate limit surfaced as something that looked like a trust misconfiguration.
func TestExchangeRetries429(t *testing.T) {
	var attempts int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if atomic.AddInt64(&attempts, 1) < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("slow down"))
			return
		}
		_, _ = w.Write([]byte(successXML))
	}))
	defer srv.Close()

	creds, err := NewAWSExchanger(WithAWSEndpoint(srv.URL), WithAWSMaxRetries(4)).
		Exchange(context.Background(), oidcToken(), awsTarget())
	if err != nil {
		t.Fatalf("a throttle should be retried, not surfaced: %v", err)
	}
	if creds == nil {
		t.Fatal("no credentials")
	}
	if got := atomic.LoadInt64(&attempts); got != 3 {
		t.Errorf("attempts = %d, want 3", got)
	}
}

// AWS also throttles with a 400 and a code in the body, which no status-code rule can see.
func TestExchangeRetriesThrottlingCodeInA400(t *testing.T) {
	var attempts int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if atomic.AddInt64(&attempts, 1) < 2 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>Throttling</Code>` +
				`<Message>Rate exceeded</Message></Error></ErrorResponse>`))
			return
		}
		_, _ = w.Write([]byte(successXML))
	}))
	defer srv.Close()

	if _, err := NewAWSExchanger(WithAWSEndpoint(srv.URL), WithAWSMaxRetries(3)).
		Exchange(context.Background(), oidcToken(), awsTarget()); err != nil {
		t.Fatalf("a 400 Throttling should be retried: %v", err)
	}
	if got := atomic.LoadInt64(&attempts); got != 2 {
		t.Errorf("attempts = %d, want 2", got)
	}
}

// A genuine 4xx must still fail immediately.
func TestExchangeDoesNotRetryRealClientErrors(t *testing.T) {
	var attempts int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&attempts, 1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(accessDeniedXML))
	}))
	defer srv.Close()

	if _, err := NewAWSExchanger(WithAWSEndpoint(srv.URL), WithAWSMaxRetries(4)).
		Exchange(context.Background(), oidcToken(), awsTarget()); err == nil {
		t.Fatal("want an error")
	}
	if got := atomic.LoadInt64(&attempts); got != 1 {
		t.Errorf("attempts = %d, want 1: a rejected trust must fail fast", got)
	}
}

// Retry-After is honoured: guessing is both less polite and less effective.
func TestRetryAfterIsHonoured(t *testing.T) {
	cases := map[string]struct {
		header string
		want   time.Duration
		ok     bool
	}{
		"delay seconds":   {"2", 2 * time.Second, true},
		"zero seconds":    {"0", 0, true},
		"padded":          {"  3 ", 3 * time.Second, true},
		"absent":          {"", 0, false},
		"nonsense":        {"soon", 0, false},
		"negative":        {"-5", 0, false},
		"http date, past": {time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat), 0, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := http.Header{}
			if tc.header != "" {
				h.Set("Retry-After", tc.header)
			}
			got, ok := retryAfter(&httpError{status: 429, header: h})
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if ok && got != tc.want {
				t.Errorf("delay = %v, want %v", got, tc.want)
			}
		})
	}
}

// Full jitter: the wait must vary, and stay inside the window.
func TestBackoffIsJitteredAndCapped(t *testing.T) {
	const base = 100 * time.Millisecond
	seen := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		d := backoffFor(base, 3, nil)
		if d < 0 || d > base<<2 {
			t.Fatalf("backoff %v outside [0, %v]", d, base<<2)
		}
		seen[d] = true
	}
	if len(seen) < 10 {
		t.Errorf("only %d distinct delays in 200 draws; jitter is not spreading load", len(seen))
	}

	if d := backoffFor(base, 30, nil); d > maxBackoff {
		t.Errorf("backoff %v exceeds the %v cap at a high attempt count", d, maxBackoff)
	}

	// An explicit Retry-After wins over the computed schedule.
	h := http.Header{}
	h.Set("Retry-After", "1")
	if d := backoffFor(base, 1, &httpError{status: 429, header: h}); d != time.Second {
		t.Errorf("Retry-After should win, got %v", d)
	}
}

func TestRetryableClassification(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   bool
	}{
		{500, "", true},
		{503, "", true},
		{429, "", true},
		{400, "<Code>Throttling</Code>", true},
		{400, "<Code>SlowDown</Code>", true},
		{400, `{"error":"rateLimitExceeded"}`, true},
		{400, "<Code>InvalidIdentityToken</Code>", false},
		{403, "AccessDenied", false},
		{404, "", false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%d/%s", tc.status, tc.body), func(t *testing.T) {
			he := &httpError{status: tc.status, body: []byte(tc.body)}
			if got := retryable(he); got != tc.want {
				t.Errorf("retryable(%d %q) = %v, want %v", tc.status, tc.body, got, tc.want)
			}
		})
	}
	if !retryable(context.DeadlineExceeded) {
		t.Error("a transport error should be retryable")
	}
	if retryable(nil) {
		t.Error("nil means success and must not be retryable")
	}
}

// A retry must not outlive the caller's context.
func TestRetryRespectsContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	_, err := NewAWSExchanger(WithAWSEndpoint(srv.URL), WithAWSMaxRetries(50)).
		Exchange(ctx, oidcToken(), awsTarget())
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "context") && !strings.Contains(err.Error(), "deadline") {
		t.Errorf("error should reflect the cancellation, got %v", err)
	}
}

// A newly created federated identity credential legitimately fails for a few minutes while Entra replicates it.
func TestRetryablePropagationVersusWrongSubject(t *testing.T) {
	entra := func(description string) error {
		return &httpError{
			status: http.StatusUnauthorized,
			body:   []byte(`{"error":"invalid_client","error_description":"` + description + `"}`),
		}
	}

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "AADSTS70021: the credential has not propagated",
			err:  entra("AADSTS70021: No matching federated identity record found for presented assertion."),
			want: true,
		},
		{
			name: "AADSTS700213: the subject is wrong",
			err:  entra("AADSTS700213: No matching federated identity record found for presented assertion subject."),
			want: false,
		},
		{
			name: "AADSTS700016: no such application",
			err:  entra("AADSTS700016: Application with identifier was not found in the directory."),
			want: false,
		},
		{
			name: "AADSTS700027: the assertion failed signature validation",
			err:  entra("AADSTS700027: Client assertion failed signature validation."),
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := retryable(tc.err); got != tc.want {
				t.Errorf("retryable = %v, want %v — retrying a wrong subject turns a clear "+
					"misconfiguration into a slow one, and not retrying propagation blames the operator "+
					"for Entra's replication delay", got, tc.want)
			}
		})
	}
}

// The failure modes a token endpoint actually exhibits in production, none of which were covered.
func TestExchangeHandlesMalformedResponses(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			"empty 200",
			func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) },
		},
		{
			"html error page",
			func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html><body>502 Bad Gateway</body></html>"))
			},
		},
		{
			"truncated xml",
			func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Cred`))
			},
		},
		{
			"content-length lies",
			func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "4096")
				_, _ = w.Write([]byte("short"))
			},
		},
		{
			"connection reset mid-body",
			func(w http.ResponseWriter, r *http.Request) {
				hj, ok := w.(http.Hijacker)
				if !ok {
					t.Skip("no hijacker")
					return
				}
				conn, _, err := hj.Hijack()
				if err != nil {
					return
				}
				// Write a partial response, then drop the connection.
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n<partial>"))
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				_ = conn.Close()
			},
		},
		{
			"gzip claimed but not sent",
			func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write([]byte("definitely not gzip"))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			creds, err := NewAWSExchanger(WithAWSEndpoint(srv.URL), WithAWSMaxRetries(0)).
				Exchange(context.Background(), oidcToken(), awsTarget())

			if err == nil {
				t.Fatalf("want an error, got credentials %v", creds)
			}
			if creds != nil {
				t.Errorf("credentials returned alongside an error: %v", creds)
			}
			// The error must be attributable to a category, or a caller cannot decide whether to retry.
			if cat := core.CategoryOf(err); cat == "" {
				t.Errorf("error carries no category: %v", err)
			}
		})
	}
}

// DNS failure is distinct from a refused connection, and both are retryable network trouble rather than a trust problem.
func TestExchangeHandlesDNSFailure(t *testing.T) {
	_, err := NewAWSExchanger(
		WithAWSEndpoint("https://this-host-does-not-exist.invalid/"),
		WithAWSMaxRetries(0),
	).Exchange(context.Background(), oidcToken(), awsTarget())

	if err == nil {
		t.Fatal("want an error")
	}
	if got := core.CategoryOf(err); got != core.ErrCategoryNetwork {
		t.Errorf("category = %q, want network for a DNS failure (err: %v)", got, err)
	}
	if !core.IsRetryable(err) {
		t.Error("a DNS failure should be retryable")
	}
}

// A TLS failure must not be reported as a trust misconfiguration: the operator would go looking at IAM instead of at their certificate store.
func TestExchangeHandlesTLSFailure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()

	// The default client does not trust httptest's self-signed certificate.
	_, err := NewAWSExchanger(WithAWSEndpoint(srv.URL), WithAWSMaxRetries(0)).
		Exchange(context.Background(), oidcToken(), awsTarget())

	if err == nil {
		t.Fatal("want an error for an untrusted certificate")
	}
	if got := core.CategoryOf(err); got != core.ErrCategoryNetwork {
		t.Errorf("category = %q, want network (err: %v)", got, err)
	}
	if strings.Contains(strings.ToLower(err.Error()), "trust missing") {
		t.Errorf("a TLS failure must not read as a trust misconfiguration: %v", err)
	}
}

// A body larger than any real STS response must not be buffered without bound.
func TestExchangeHandlesAnEnormousBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		chunk := strings.Repeat("x", 64*1024)
		for i := 0; i < 16; i++ { // ~1 MiB
			if _, err := w.Write([]byte(chunk)); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	_, err := NewAWSExchanger(WithAWSEndpoint(srv.URL), WithAWSMaxRetries(0)).
		Exchange(context.Background(), oidcToken(), awsTarget())
	if err == nil {
		t.Fatal("want an error")
	}
	// The error is a diagnostic; it must not carry a megabyte of response.
	if n := len(err.Error()); n > 4096 {
		t.Errorf("error is %d bytes; the body should be capped", n)
	}
}

// Every exchanger must behave the same way, or a caller's error handling is per-cloud guesswork.
func TestAllExchangersRejectAnEmptyBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()

	const gcpAud = "//iam.googleapis.com/projects/1/x"
	cases := map[string]func() error{
		"aws": func() error {
			_, err := NewAWSExchanger(WithAWSEndpoint(srv.URL), WithAWSMaxRetries(0)).
				Exchange(context.Background(), oidcToken(), awsTarget())
			return err
		},
		"gcp": func() error {
			_, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL)).Exchange(
				context.Background(), oidcTokenFor(gcpAud),
				core.GCPTarget{WorkloadIdentityPool: gcpAud})
			return err
		},
		"azure": func() error {
			_, err := NewAzureExchanger(WithAzureEndpoint(srv.URL)).Exchange(
				context.Background(), oidcTokenFor(core.DefaultAzureAudience),
				core.AzureTarget{
					Tenant:   "11111111-1111-1111-1111-111111111111",
					ClientID: "22222222-2222-2222-2222-222222222222",
					Scope:    "https://storage.azure.com/.default",
				})
			return err
		},
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			err := call()
			if err == nil {
				t.Fatal("an empty 200 must not be treated as success")
			}
			if !strings.Contains(err.Error(), name) {
				t.Errorf("error should name the provider for triage: %v", err)
			}
		})
	}
}

func TestOpenAIRejectsATokenWithNoLifetimeAndCategorizesErrors(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"access_token":"t","expires_in":0}`))
	}))
	defer srv.Close()
	e := NewOpenAIExchanger(WithOpenAIEndpoint(srv.URL), WithOpenAIHTTPClient(srv.Client()))
	if _, err := e.Exchange(context.Background(), oidcProof(core.DefaultOpenAIAudience), openaiTarget()); err == nil {
		t.Error("a token with no expiry was accepted")
	}
	status = http.StatusUnauthorized
	_, err := e.Exchange(context.Background(), oidcProof(core.DefaultOpenAIAudience), openaiTarget())
	if got := core.CategoryOf(err); got != core.ErrCategoryAuth {
		t.Errorf("category = %q, want auth (%v)", got, err)
	}
}

func TestExhaustedRetriesReportTheLastStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	_, status, err := doWithRetry(context.Background(), srv.Client(), 1, 0, func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, srv.URL, nil)
	})
	if err == nil || status != http.StatusServiceUnavailable {
		t.Errorf("status = %d, err = %v", status, err)
	}
}
