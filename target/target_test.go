package target

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func TestForReturnsExchangerPerCloud(t *testing.T) {
	for _, c := range []core.Cloud{core.AWS, core.GCP, core.Azure} {
		ex, err := For(c)
		if err != nil {
			t.Errorf("For(%s): %v", c, err)
		}
		if ex == nil {
			t.Errorf("For(%s): nil exchanger", c)
		}
	}
	if _, err := For(core.Cloud("oracle")); err == nil {
		t.Error("For(oracle): want error for unsupported target cloud")
	}
}

// A proof minted for one target must never reach another's STS.
func TestExchangeRefusesAProofMintedForAnotherTarget(t *testing.T) {
	var reached bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		_, _ = w.Write([]byte(`{"access_token":"t","expires_in":3600}`))
	}))
	defer srv.Close()

	// Minted for Azure, presented to GCP.
	tok := oidcTokenFor("api://AzureADTokenExchange")
	_, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL)).Exchange(
		context.Background(), tok,
		core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/x"})

	if err == nil {
		t.Fatal("want a refusal")
	}
	if !strings.Contains(err.Error(), "audience binding violation") {
		t.Errorf("unexpected error: %v", err)
	}
	if reached {
		t.Error("the proof was transmitted before the check; disclosure already happened")
	}
}

func TestExchangeAllowsAMatchingAudience(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"t","expires_in":3600}`))
	}))
	defer srv.Close()

	const aud = "//iam.googleapis.com/projects/1/x"
	if _, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL)).Exchange(
		context.Background(), oidcTokenFor(aud),
		core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/x", TokenAudience: aud}); err != nil {
		t.Fatalf("matching audience must be allowed: %v", err)
	}
}

// A token with no recorded audience cannot be checked, and we do not pretend to.
func TestExchangeAllowsATokenWithNoRecordedAudience(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"t","expires_in":3600}`))
	}))
	defer srv.Close()

	tok := &core.SourceToken{Kind: core.OIDC, Value: "eyJ.a.b"} // no Audience
	if _, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL)).Exchange(
		context.Background(), tok,
		core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/x"}); err != nil {
		t.Fatalf("unverifiable audience must not be treated as a mismatch: %v", err)
	}
}

func TestAzureTenantValidation(t *testing.T) {
	valid := []string{
		"11111111-1111-1111-1111-111111111111",
		"contoso.onmicrosoft.com",
		"example.co.uk",
	}
	invalid := []string{
		"common", "organizations", "consumers", "COMMON",
		"../../evil", "evil.com/x", "tenant-123", "", "  ",
		"11111111-1111-1111-1111-111111111111/../other",
		"tenant?x=1",
	}
	for _, v := range valid {
		if err := core.ValidateAzureTenant(v); err != nil {
			t.Errorf("core.ValidateAzureTenant(%q) = %v, want nil", v, err)
		}
	}
	for _, v := range invalid {
		if err := core.ValidateAzureTenant(v); err == nil {
			t.Errorf("core.ValidateAzureTenant(%q) = nil, want an error", v)
		}
	}
}

// A multi-tenant alias would mean "whichever tenant the assertion resolves to", which for a federated grant is precisely the decision we must not delegate.
func TestAzureExchangeRefusesMultiTenantAlias(t *testing.T) {
	_, err := NewAzureExchanger().Exchange(context.Background(),
		oidcTokenFor("api://AzureADTokenExchange"),
		core.AzureTarget{
			Tenant:   "common",
			ClientID: "22222222-2222-2222-2222-222222222222",
			Scope:    "https://storage.azure.com/.default",
		})
	if err == nil {
		t.Fatal("want a refusal for the common endpoint")
	}
	if !strings.Contains(err.Error(), "multi-tenant alias") {
		t.Errorf("unexpected error: %v", err)
	}
}

func serve(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A 2xx whose body does not carry credentials is a failure, not a success with empty fields.
func TestAWSExchangeRejectsSuccessWithoutCredentials(t *testing.T) {
	// The SDK reads the request id from the header STS sends, not from the body.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("x-amzn-RequestId", "req-empty")
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse>
	  <ResponseMetadata><RequestId>req-empty</RequestId></ResponseMetadata>
	</AssumeRoleWithWebIdentityResponse>`))
	}))
	defer srv.Close()

	_, err := NewAWSExchanger(WithAWSEndpoint(srv.URL)).
		Exchange(context.Background(), oidcToken(), awsTarget())
	if err == nil {
		t.Fatal("want an error for a 2xx with no credentials")
	}
	if !strings.Contains(err.Error(), "no credentials") {
		t.Errorf("error should say what was missing, got: %v", err)
	}
	if !strings.Contains(err.Error(), "req-empty") {
		t.Errorf("error should carry the STS request-id for support, got: %v", err)
	}
}

// An unparseable Expiration used to be discarded, yielding a zero Expiry — which Credentials.Expired then treated as "never expires", so the cache served dead credentials for the life of the process.
func TestAWSExchangeRejectsUnparseableExpiration(t *testing.T) {
	srv := serve(t, 200, `<AssumeRoleWithWebIdentityResponse>
	  <AssumeRoleWithWebIdentityResult><Credentials>
	    <AccessKeyId>ASIA123</AccessKeyId>
	    <SecretAccessKey>secretkey</SecretAccessKey>
	    <SessionToken>sessiontoken</SessionToken>
	    <Expiration>not-a-timestamp</Expiration>
	  </Credentials></AssumeRoleWithWebIdentityResult>
	  <ResponseMetadata><RequestId>req-bad-exp</RequestId></ResponseMetadata>
	</AssumeRoleWithWebIdentityResponse>`)

	_, err := NewAWSExchanger(WithAWSEndpoint(srv.URL)).
		Exchange(context.Background(), oidcToken(), awsTarget())
	if err == nil {
		t.Fatal("want an error for an unparseable Expiration, not credentials with a zero expiry")
	}
	if !strings.Contains(err.Error(), "not-a-timestamp") {
		t.Errorf("error should quote the offending value, got: %v", err)
	}
}

func TestGCPExchangeRejectsMissingExpiresIn(t *testing.T) {
	srv := serve(t, 200, `{"access_token":"ya29.federated"}`)

	const aud = "//iam.googleapis.com/projects/1/x"
	_, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL)).Exchange(
		context.Background(), oidcTokenFor(aud),
		core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/x", TokenAudience: aud})
	if err == nil {
		t.Fatal("want an error when expires_in is absent")
	}
	if !strings.Contains(err.Error(), "expires_in") {
		t.Errorf("error should name the missing field, got: %v", err)
	}
}

func TestGCPImpersonationRejectsUnparseableExpireTime(t *testing.T) {
	// One server answers both the STS exchange and the impersonation call.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "generateAccessToken") {
			_, _ = w.Write([]byte(`{"accessToken":"sa-token","expireTime":"whenever"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"ya29.federated","expires_in":3600}`))
	}))
	defer srv.Close()

	const aud = "//iam.googleapis.com/projects/1/x"
	_, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL), WithGCPIAMEndpoint(srv.URL)).Exchange(
		context.Background(), oidcTokenFor(aud),
		core.GCPTarget{
			WorkloadIdentityPool:      "//iam.googleapis.com/projects/1/x",
			TokenAudience:             aud,
			ImpersonateServiceAccount: "sa@p.iam.gserviceaccount.com",
		})
	if err == nil {
		t.Fatal("want an error for an unparseable expireTime")
	}
	if !strings.Contains(err.Error(), "whenever") {
		t.Errorf("error should quote the offending value, got: %v", err)
	}
}

func TestAzureExchangeRejectsMissingExpiresIn(t *testing.T) {
	_, err := fakeEntra(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"entra-token"}`))
	}).Exchange(
		context.Background(), oidcTokenFor("api://AzureADTokenExchange"),
		core.AzureTarget{
			Tenant:   "11111111-1111-1111-1111-111111111111",
			ClientID: "22222222-2222-2222-2222-222222222222",
			Scope:    "https://storage.azure.com/.default",
		})
	if err == nil {
		t.Fatal("want an error when expires_in is absent")
	}
	if !strings.Contains(err.Error(), "expires_in") {
		t.Errorf("error should name the missing field, got: %v", err)
	}
}

// A caller of Exchange must be able to tell "the network is down" from "the trust is misconfigured" from "we are being throttled" — without matching on message text.
func TestExchangeErrorsCarryACategory(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantCat      core.ErrorCategory
		wantRetry    bool
		wantSentinel error
	}{
		{"throttled", http.StatusTooManyRequests, "slow down", core.ErrCategoryRateLimit, true, nil},
		{"server error", http.StatusBadGateway, "oops", core.ErrCategoryNetwork, true, nil},
		{
			"trust rejected", http.StatusForbidden, accessDeniedXML,
			core.ErrCategoryAuth, false, core.ErrTrustMissing,
		},
		{"bad request", http.StatusBadRequest, "<Error><Code>ValidationError</Code></Error>",
			core.ErrCategoryValidation, false, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			_, err := NewAWSExchanger(WithAWSEndpoint(srv.URL), WithAWSMaxRetries(0)).
				Exchange(context.Background(), oidcToken(), awsTarget())
			if err == nil {
				t.Fatal("want an error")
			}
			if got := core.CategoryOf(err); got != tc.wantCat {
				t.Errorf("category = %q, want %q (err: %v)", got, tc.wantCat, err)
			}
			if got := core.IsRetryable(err); got != tc.wantRetry {
				t.Errorf("retryable = %v, want %v", got, tc.wantRetry)
			}
			// The sentinels must survive categorisation, or existing callers break.
			if tc.wantSentinel != nil && !errors.Is(err, tc.wantSentinel) {
				t.Errorf("errors.Is(%v) lost the sentinel", tc.wantSentinel)
			}
		})
	}
}

func TestTransportFailuresAreCategorized(t *testing.T) {
	// Nothing listening: a dial failure, which is retryable network trouble.
	_, err := NewAWSExchanger(WithAWSEndpoint("http://127.0.0.1:1"), WithAWSMaxRetries(0)).
		Exchange(context.Background(), oidcToken(), awsTarget())
	if err == nil {
		t.Fatal("want an error")
	}
	if got := core.CategoryOf(err); got != core.ErrCategoryNetwork {
		t.Errorf("category = %q, want network", got)
	}
	if !core.IsRetryable(err) {
		t.Error("a dial failure should be retryable")
	}

	// A cancelled caller is a timeout, and must NOT be retried: the caller has already given up.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err = NewAWSExchanger(WithAWSEndpoint(srv.URL), WithAWSMaxRetries(0)).
		Exchange(ctx, oidcToken(), awsTarget())
	if err == nil {
		t.Fatal("want an error")
	}
	if got := core.CategoryOf(err); got != core.ErrCategoryTimeout {
		t.Errorf("category = %q, want timeout (err: %v)", got, err)
	}
	if core.IsRetryable(err) {
		t.Error("a cancelled caller must not be retried")
	}
}

// Data-plane sentinels that never reach an HTTP call must still categorize.
func TestSentinelsCategorizeWithoutAnHTTPResponse(t *testing.T) {
	cases := map[error]core.ErrorCategory{
		core.ErrTrustMissing:         core.ErrCategoryAuth,
		core.ErrNotThisRuntime:       core.ErrCategoryValidation,
		core.ErrNonFederatableSource: core.ErrCategoryValidation,
		core.ErrNoFirstClassPath:     core.ErrCategoryValidation,
		core.ErrRuntimeMismatch:      core.ErrCategoryValidation,
	}
	for err, want := range cases {
		if got := core.CategoryOf(err); got != want {
			t.Errorf("CategoryOf(%v) = %q, want %q", err, got, want)
		}
	}
	if got := core.CategoryOf(nil); got != "" {
		t.Errorf("CategoryOf(nil) = %q, want empty", got)
	}
}

// The token endpoint echoes the assertion back inside its error description.
const echoingErrorBody = `{"error":"invalid_client","error_description":"AADSTS700027: ` +
	`client assertion eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOm9yZy9yZXBvIn0.NOTAREALSIGNATURE ` +
	`failed signature validation."}`

func TestExchangeErrorsDoNotEchoTheAssertion(t *testing.T) {
	_, err := fakeEntra(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(echoingErrorBody))
	}).Exchange(
		context.Background(),
		&core.SourceToken{Kind: core.OIDC, Value: "eyJ.assertion.sig", Audience: "api://AzureADTokenExchange"},
		core.AzureTarget{
			Tenant:   "11111111-1111-1111-1111-111111111111",
			ClientID: "22222222-2222-2222-2222-222222222222",
			Scope:    "https://storage.azure.com/.default",
		})
	if err == nil {
		t.Fatal("want an error")
	}
	msg := err.Error()

	if strings.Contains(msg, "NOTAREALSIGNATURE") {
		t.Errorf("error echoed the assertion back:\n  %s", msg)
	}
	if !strings.Contains(msg, "[REDACTED]") {
		t.Errorf("error should show a redaction marker:\n  %s", msg)
	}
	// The diagnosis must survive redaction, or we have traded a leak for an unusable error.
	for _, want := range []string{"AADSTS700027", "invalid_client", "400"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error dropped %q, which is what makes it actionable:\n  %s", want, msg)
		}
	}
}

func TestExchangeErrorsAreLengthCapped(t *testing.T) {
	huge := strings.Repeat("x", 20_000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad","detail":"` + huge + `"}`))
	}))
	defer srv.Close()

	_, err := NewAWSExchanger(WithAWSEndpoint(srv.URL)).
		Exchange(context.Background(), oidcToken(), awsTarget())
	if err == nil {
		t.Fatal("want an error")
	}
	if n := len(err.Error()); n > 2000 {
		t.Errorf("error is %d bytes; an error is a diagnostic, not a transcript", n)
	}
}

// Every exchanger is exported, so a nil proof is an error to return, not a panic.
func TestExchangeRejectsANilProof(t *testing.T) {
	for _, c := range []core.Cloud{core.AWS, core.GCP, core.Azure, core.Anthropic, core.OpenAI} {
		ex, err := For(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ex.Exchange(context.Background(), nil, nil); err == nil || !strings.Contains(err.Error(), "source proof is required") {
			t.Errorf("%s: err = %v, want a refusal naming the missing proof", c, err)
		}
	}
}

// A redirect from the token endpoint is refused, and refused once: every retry would post the proof to the redirecting endpoint again.
func TestARefusedRedirectIsNotRetried(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	tok := &core.SourceToken{Kind: core.OIDC, Value: "a.b.c", Audience: "aud"}
	const pool = "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q"

	for name, exchange := range map[string]func() error{
		"openai": func() error {
			_, err := NewOpenAIExchanger(WithOpenAIEndpoint(srv.URL)).Exchange(context.Background(), tok,
				core.OpenAITarget{IdentityProviderID: "wip_x", ServiceAccountID: "sa_x", TokenAudience: "aud"})
			return err
		},
		"gcp": func() error {
			gcpTok := *tok
			gcpTok.Audience = pool
			_, err := NewGCPExchanger(WithGCPSTSEndpoint(srv.URL)).Exchange(context.Background(), &gcpTok,
				core.GCPTarget{WorkloadIdentityPool: pool})
			return err
		},
		"aws": func() error {
			_, err := NewAWSExchanger(WithAWSEndpoint(srv.URL)).Exchange(context.Background(), tok,
				core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/x", TokenAudience: "aud"})
			return err
		},
	} {
		attempts.Store(0)
		if err := exchange(); err == nil {
			t.Errorf("%s: the redirect was followed", name)
		}
		if n := attempts.Load(); n != 1 {
			t.Errorf("%s: %d attempts, want 1", name, n)
		}
	}
}
