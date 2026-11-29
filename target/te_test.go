package target

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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

// answer is a response as the retry policy and the backoff see one.
func answer(status int, body string, header ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

// Retry-After is honoured on the two statuses that define it, up to maxBackoff: guessing is both less polite and less effective, and "Retry-After: 3600" must not park a caller.
func TestRetryAfterIsHonouredAndCapped(t *testing.T) {
	const scheduled = -1 // not honoured: the wait comes from the jittered schedule instead
	cases := map[string]struct {
		status int
		header string
		want   time.Duration
	}{
		"delay seconds":          {429, "2", 2 * time.Second},
		"zero seconds":           {429, "0", 0},
		"on a 503":               {503, "1", time.Second},
		"over the cap":           {429, "3600", maxBackoff},
		"http date, past":        {429, time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat), 0},
		"http date, far future":  {503, time.Now().Add(time.Hour).UTC().Format(http.TimeFormat), maxBackoff},
		"absent":                 {429, "", scheduled},
		"nonsense":               {429, "soon", scheduled},
		"negative":               {429, "-5", scheduled},
		"on a status without it": {500, "4", scheduled},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := retryWait(0, defaultBackoff, 0, answer(tc.status, "", "Retry-After", tc.header))
			if tc.want == scheduled {
				if got < 0 || got > defaultBackoff {
					t.Errorf("delay = %v, want the schedule's [0, %v]", got, defaultBackoff)
				}
			} else if got != tc.want {
				t.Errorf("delay = %v, want %v", got, tc.want)
			}
		})
	}
}

// The wait must vary, stay inside its window, and never pass the cap.
func TestBackoffIsJitteredAndCapped(t *testing.T) {
	seen := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		d := retryWait(0, defaultBackoff, 2, nil)
		if d < 0 || d > 3*defaultBackoff {
			t.Fatalf("backoff %v outside [0, %v]", d, 3*defaultBackoff)
		}
		seen[d] = true
		time.Sleep(time.Microsecond) // the library seeds its jitter from the clock
	}
	if len(seen) < 10 {
		t.Errorf("only %d distinct delays in 200 draws; jitter is not spreading load", len(seen))
	}
	for i := 0; i < 50; i++ {
		if d := retryWait(0, defaultBackoff, 5000, nil); d > maxBackoff {
			t.Fatalf("backoff %v exceeds the %v cap at a high attempt count", d, maxBackoff)
		}
	}
}

func TestRetryableClassification(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   bool
	}{
		{200, "", false},
		{500, "", true},
		{503, "", true},
		{501, "", false},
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
			resp := answer(tc.status, tc.body)
			got, err := shouldRetry(context.Background(), resp, nil)
			if got != tc.want || err != nil {
				t.Errorf("shouldRetry(%d %q) = %v, %v; want %v", tc.status, tc.body, got, err, tc.want)
			}
			// Whoever reads the response next must still find the body.
			if left, _ := io.ReadAll(resp.Body); string(left) != tc.body {
				t.Errorf("the body was consumed by the policy: %q", left)
			}
		})
	}
	if retry, _ := shouldRetry(context.Background(), nil, io.ErrUnexpectedEOF); !retry {
		t.Error("a transport error should be retryable")
	}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	if retry, err := shouldRetry(done, answer(503, ""), nil); retry || !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled caller must not be retried: retry = %v, err = %v", retry, err)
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
	entra := func(description string) *http.Response {
		return answer(http.StatusUnauthorized, `{"error":"invalid_client","error_description":"`+description+`"}`)
	}

	for _, tc := range []struct {
		name string
		resp *http.Response
		want bool
	}{
		{
			name: "AADSTS70021: the credential has not propagated",
			resp: entra("AADSTS70021: No matching federated identity record found for presented assertion."),
			want: true,
		},
		{
			name: "AADSTS700213: the subject is wrong",
			resp: entra("AADSTS700213: No matching federated identity record found for presented assertion subject."),
			want: false,
		},
		{
			name: "AADSTS700016: no such application",
			resp: entra("AADSTS700016: Application with identifier was not found in the directory."),
			want: false,
		},
		{
			name: "AADSTS700027: the assertion failed signature validation",
			resp: entra("AADSTS700027: Client assertion failed signature validation."),
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := shouldRetry(context.Background(), tc.resp, nil); got != tc.want {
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
			// azidentity needs a TLS authority that serves the tenant's OpenID configuration; the token endpoint is the empty 200.
			_, err := fakeEntra(t, func(http.ResponseWriter, *http.Request) {}).Exchange(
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

// Out of retries, the failure reported is the last one; every attempt carried the whole request body; and the retry library, which logs each request unless told not to, wrote nothing.
func TestExhaustedRetriesReportTheLastStatusResendTheBodyAndLogNothing(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(sent))
		if len(bodies) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("still down"))
	}))
	defer srv.Close()

	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = write, write
	transport := newRetryTransport(srv.Client(), 1)
	// An io.Reader that is not a known rewindable type, as a library may hand over.
	req, _ := http.NewRequest(http.MethodPost, srv.URL, io.MultiReader(strings.NewReader("grant=x&assertion=y")))
	resp, doErr := transport.RoundTrip(req)
	os.Stdout, os.Stderr = stdout, stderr
	_ = write.Close()
	logged, _ := io.ReadAll(read)

	var he *httpError
	if resp != nil || !errors.As(doErr, &he) || he.status != http.StatusServiceUnavailable || string(he.body) != "still down" {
		t.Errorf("resp = %v, err = %v; want the last 503 and its body", resp, doErr)
	}
	if transport.status != http.StatusServiceUnavailable || !strings.Contains(doErr.Error(), "exhausted retries") {
		t.Errorf("status = %d, err = %v", transport.status, doErr)
	}
	if len(bodies) != 2 || bodies[0] != "grant=x&assertion=y" || bodies[1] != bodies[0] {
		t.Errorf("request bodies = %q, want the same body on both attempts", bodies)
	}
	if len(logged) != 0 {
		t.Errorf("the retry library wrote to the process output: %q", logged)
	}
}

// A long Retry-After is waited out only as long as the caller is willing to wait.
func TestRetryWaitEndsWithTheCallersContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "4")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	const aud = "//iam.googleapis.com/projects/1/x"
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL)).Exchange(ctx, oidcTokenFor(aud), core.GCPTarget{WorkloadIdentityPool: aud})
	if waited := time.Since(start); waited > 2*time.Second {
		t.Errorf("waited %v after the context ended", waited)
	}
	if got := core.CategoryOf(err); got != core.ErrCategoryTimeout || core.IsRetryable(err) {
		t.Errorf("category = %q, retryable = %v, want a timeout that is not retried (%v)", got, core.IsRetryable(err), err)
	}
}
