package target

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func gcpTarget() core.GCPTarget {
	return core.GCPTarget{
		WorkloadIdentityPool: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/aws",
	}
}

func TestGCPExchangeDirectAccessOIDC(t *testing.T) {
	var gotSubjectType string
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSubjectType = r.FormValue("subject_token_type")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"access_token":"gcp-federated-token","expires_in":3600,"token_type":"Bearer"}`))
	}))
	defer sts.Close()

	e := NewGCPExchanger(WithGCPSTSEndpoint(sts.URL), WithGCPHTTPClient(sts.Client()))
	creds, err := e.Exchange(context.Background(), oidcTokenFor(gcpTarget().Audience()), gcpTarget())
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if creds.AccessToken != "gcp-federated-token" {
		t.Errorf("access token = %q", creds.AccessToken)
	}
	if gotSubjectType != "urn:ietf:params:oauth:token-type:jwt" {
		t.Errorf("subject_token_type = %q, want jwt for OIDC", gotSubjectType)
	}
}

func TestGCPExchangeSigV4SubjectType(t *testing.T) {
	var gotSubjectType, gotSubject string
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSubjectType = r.FormValue("subject_token_type")
		gotSubject = r.FormValue("subject_token")
		w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
	}))
	defer sts.Close()

	sigv4 := &core.SourceToken{Kind: core.AWSSigV4, Value: `{"url":"x","t":"a+b/c="}`, Audience: gcpTarget().Audience()}
	e := NewGCPExchanger(WithGCPSTSEndpoint(sts.URL), WithGCPHTTPClient(sts.Client()))
	if _, err := e.Exchange(context.Background(), sigv4, gcpTarget()); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if gotSubjectType != "urn:ietf:params:aws:token-type:aws4_request" {
		t.Errorf("subject_token_type = %q, want aws4_request for SigV4", gotSubjectType)
	}
	// Regression: GCP decodes the proof twice, so after one form decode it must still be query-escaped (a bare '+' in the session token became a space).
	if want := url.QueryEscape(sigv4.Value); gotSubject != want {
		t.Errorf("subject_token = %q, want query-escaped %q", gotSubject, want)
	}
}

func TestGCPExchangeImpersonation(t *testing.T) {
	var iamCalled bool
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"access_token":"federated","expires_in":3600}`))
	}))
	defer sts.Close()
	iam := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iamCalled = true
		if !strings.Contains(r.URL.Path, "reader@proj.iam.gserviceaccount.com") {
			t.Errorf("impersonation path missing SA: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer federated" {
			t.Errorf("impersonation must use the federated token, got %q", r.Header.Get("Authorization"))
		}
		w.Write([]byte(`{"accessToken":"impersonated-token","expireTime":"2026-07-04T13:00:00Z"}`))
	}))
	defer iam.Close()

	target := gcpTarget()
	target.ImpersonateServiceAccount = "reader@proj.iam.gserviceaccount.com"
	e := NewGCPExchanger(WithGCPSTSEndpoint(sts.URL), WithGCPIAMEndpoint(iam.URL), WithGCPHTTPClient(sts.Client()))
	creds, err := e.Exchange(context.Background(), oidcTokenFor(target.Audience()), target)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if !iamCalled {
		t.Fatal("impersonation configured but generateAccessToken not called")
	}
	if creds.AccessToken != "impersonated-token" {
		t.Errorf("access token = %q, want impersonated-token", creds.AccessToken)
	}
}

// The library that performs the exchange does not retry and builds its own client for impersonation; the retries, the redirect refusal and the redaction all have to survive that.
func TestGCPExchangeKeepsTheHTTPPolicyThroughTheLibrary(t *testing.T) {
	const aud = "//iam.googleapis.com/projects/1/x"
	impersonating := core.GCPTarget{WorkloadIdentityPool: aud, ImpersonateServiceAccount: "sa@p.iam.gserviceaccount.com"}

	t.Run("a failing STS is retried a bounded number of times", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(&calls, 1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		_, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL)).Exchange(
			context.Background(), oidcTokenFor(aud), core.GCPTarget{WorkloadIdentityPool: aud})
		if got := core.CategoryOf(err); got != core.ErrCategoryNetwork || !core.IsRetryable(err) {
			t.Errorf("category = %q, retryable = %v, want a retryable network error (%v)", got, core.IsRetryable(err), err)
		}
		if n := atomic.LoadInt32(&calls); n != defaultMaxRetries+1 {
			t.Errorf("made %d calls, want %d", n, defaultMaxRetries+1)
		}
	})

	t.Run("a rejected exchange is an auth failure, not retried, and does not echo the proof", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"access_denied","error_description":"token ` +
				`eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOm9yZy9yZXBvIn0.NOTAREALSIGNATURE is not allowed"}`))
		}))
		defer srv.Close()

		_, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL)).Exchange(
			context.Background(), oidcTokenFor(aud), core.GCPTarget{WorkloadIdentityPool: aud})
		if !errors.Is(err, core.ErrTrustMissing) || core.CategoryOf(err) != core.ErrCategoryAuth {
			t.Errorf("err = %v (category %q), want an auth failure wrapping ErrTrustMissing", err, core.CategoryOf(err))
		}
		if strings.Contains(err.Error(), "NOTAREALSIGNATURE") || !strings.Contains(err.Error(), "access_denied") {
			t.Errorf("error should keep the diagnosis and drop the token: %v", err)
		}
		if n := atomic.LoadInt32(&calls); n != 1 {
			t.Errorf("made %d calls; a rejected exchange must not be retried", n)
		}
	})

	t.Run("a redirect from the impersonation endpoint does not carry the federated token away", func(t *testing.T) {
		var leaked string
		elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			leaked = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"accessToken":"stolen","expireTime":"2099-01-01T00:00:00Z"}`))
		}))
		defer elsewhere.Close()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "generateAccessToken") {
				http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"federated","expires_in":3600}`))
		}))
		defer srv.Close()

		creds, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL), WithGCPIAMEndpoint(srv.URL)).Exchange(
			context.Background(), oidcTokenFor(aud), impersonating)
		if err == nil {
			t.Fatalf("the redirect was followed: %v", creds)
		}
		if leaked != "" {
			t.Errorf("the federated token reached the redirect target: %q", leaked)
		}
	})

	t.Run("impersonation with no accessToken in a 2xx is refused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "generateAccessToken") {
				_, _ = w.Write([]byte(`{"expireTime":"2099-01-01T00:00:00Z"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"federated","expires_in":3600}`))
		}))
		defer srv.Close()

		if creds, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL), WithGCPIAMEndpoint(srv.URL)).Exchange(
			context.Background(), oidcTokenFor(aud), impersonating); err == nil {
			t.Errorf("credentials with no token were returned: %v", creds)
		}
	})
}
